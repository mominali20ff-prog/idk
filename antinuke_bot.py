"""
Guardian Anti-Nuke Bot  v5.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━
Anti-Nuke  : channel/role/ban/kick/webhook/permission/bot-add protection
AutoMod    : invite filter, Roblox links, swear filter, spam, mentions, caps, emojis, ghost-ping
Ping Guard : only Administrator can ping protected roles
Theme      : Dark & serious
Access     : Server owner ONLY (whitelist for ping-guard management)
DM Owner   : Every incident, violation, nuke, raid
"""

import discord
from discord.ext import commands
from discord import app_commands
import json, os, time, uuid, asyncio, re
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta

TOKEN  = os.environ["DISCORD_TOKEN"]
PREFIX = "."

# ═══════════════════════════════════════════════════════════
#  PERSISTENCE
# ═══════════════════════════════════════════════════════════
DATA_FILE = "antinuke_data.json"

DEFAULT_GUILD = {
    "enabled": False,
    "punishment": "ban",
    "logs_channel": None,
    "maintenance": False,
    "whitelist": [],
    "trusted_bots": [],
    "ignored_channels": [],
    "protected_roles": [],
    "ping_exempt": [],
    "modules": {
        "channels": True, "roles": True, "bans": True, "kicks": True,
        "webhooks": True, "permissions": True, "guild": True,
        "botadd": True, "pingguard": True,
    },
    "limits": {
        "bans":        [5, 10],
        "kicks":       [8, 10],
        "channels":    [3,  5],
        "roles":       [3,  5],
        "webhooks":    [5, 10],
        "ch_create":   [10,10],
        "role_create": [5, 10],
    },
    # AutoMod config
    "automod": {
        "enabled": False,
        "block_invites":   True,   # Discord invites
        "block_roblox":    True,   # Roblox game links
        "block_links":     False,  # all external links
        "anti_swear":      True,
        "anti_spam":       True,   # same msg fast
        "anti_mention":    True,   # too many mentions
        "anti_caps":       True,   # too many caps
        "anti_emoji":      True,   # too many emojis
        "anti_ghostping":  True,
        "spam_threshold":  5,      # msgs in window
        "spam_window":     5,      # seconds
        "mention_limit":   5,
        "caps_percent":    70,     # % caps to trigger
        "emoji_limit":     10,
        "custom_words":    [],     # extra banned words
        "log_channel":     None,
    },
    "stats": {"incidents": 0, "punished": 0, "restored": 0, "last_incident": None},
    "incidents": [],
    "backups": {},
    "raid_mode": False,
    "join_log": [],
}

# Built-in swear list (extend via .automod words add)
DEFAULT_SWEARS = [
    "nigger","nigga","faggot","fag","retard","cunt","kys","kill yourself",
    "suck my","fuck you","bitch","motherfucker","asshole","bastard","whore",
    "slut","dick","cock","pussy","shit","bullshit","jackass"
]

def _load():
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE) as f: return json.load(f)
        except Exception: pass
    return {"guilds": {}}

def _save():
    with open(DATA_FILE, "w") as f:
        json.dump(STATE, f, indent=2, default=str)

STATE = _load()
STATE.setdefault("guilds", {})

def gconf(gid):
    g = STATE["guilds"].setdefault(str(gid), {})
    for k, v in DEFAULT_GUILD.items():
        if k not in g:
            g[k] = json.loads(json.dumps(v))
        elif isinstance(v, dict):
            for kk, vv in v.items():
                g[k].setdefault(kk, vv)
    return g

def save(): _save()

# ═══════════════════════════════════════════════════════════
#  TRACKERS
# ═══════════════════════════════════════════════════════════
def _t(): return defaultdict(lambda: defaultdict(lambda: deque(maxlen=50)))
trackers = {k: _t() for k in
            ["bans","kicks","channels","roles","webhooks","ch_create","role_create"]}

spam_tracker  = defaultdict(lambda: defaultdict(lambda: deque(maxlen=20)))  # gid->uid->timestamps
ghost_tracker = defaultdict(lambda: {})  # gid -> {msg_id: (author_id, mentions, ts)}

def record(kind, gid, uid): trackers[kind][gid][uid].append(time.time())
def recent_count(kind, gid, uid, window):
    cutoff = time.time() - window
    dq = trackers[kind][gid][uid]
    while dq and dq[0] < cutoff: dq.popleft()
    return len(dq)

# ═══════════════════════════════════════════════════════════
#  SNAPSHOT BUFFERS
# ═══════════════════════════════════════════════════════════
deleted_channels_buf = defaultdict(lambda: deque(maxlen=30))
deleted_roles_buf    = defaultdict(lambda: deque(maxlen=30))

def snapshot_channel(ch):
    ow = []
    for t, p in ch.overwrites.items():
        a, d = p.pair()
        ow.append({"target_id": t.id, "is_role": isinstance(t, discord.Role),
                   "allow": a.value, "deny": d.value})
    return {
        "name": ch.name, "type": str(ch.type),
        "category_id":   ch.category.id   if ch.category else None,
        "category_name": ch.category.name if ch.category else None,
        "position": ch.position,
        "topic":    getattr(ch,"topic",None), "nsfw": getattr(ch,"nsfw",False),
        "slowmode": getattr(ch,"slowmode_delay",0), "bitrate": getattr(ch,"bitrate",None),
        "user_limit": getattr(ch,"user_limit",None),
        "overwrites": ow, "deleted_at": time.time()
    }

def snapshot_role(r):
    return {"name": r.name, "permissions": r.permissions.value,
            "color": r.color.value, "hoist": r.hoist,
            "mentionable": r.mentionable, "position": r.position,
            "deleted_at": time.time()}

# ═══════════════════════════════════════════════════════════
#  BOT SETUP
# ═══════════════════════════════════════════════════════════
intents = discord.Intents.default()
intents.guilds = True; intents.members = True
intents.message_content = True; intents.bans = True

bot = commands.Bot(command_prefix=PREFIX, intents=intents, help_command=None)

KNOWN_TRUSTED_BOTS = {
    508391840525975553, 557628352828014614, 235148962103951360,
    159985870458322944, 155149108183695360, 282859044593598464
}

# ═══════════════════════════════════════════════════════════
#  DARK THEME EMBED FACTORY
# ═══════════════════════════════════════════════════════════
C_OK     = 0x2ECC71
C_BAD    = 0xE74C3C
C_WARN   = 0xFF6B35
C_INFO   = 0x2C2F33
C_ACCENT = 0x992D22
C_PURPLE = 0x71368A
C_GOLD   = 0xC27C0E
C_BLUE   = 0x206694
FOOTER   = "Guardian Anti-Nuke  •  Owner only"

def _e(color):
    e = discord.Embed(color=color, timestamp=datetime.utcnow())
    e.set_footer(text=FOOTER); return e

def ok(title, desc=""):
    e = _e(C_OK); e.title = f"✅  {title}"
    if desc: e.description = desc; return e

def bad(title, desc=""):
    e = _e(C_BAD); e.title = f"⛔  {title}"
    if desc: e.description = desc; return e

def warn(title, desc=""):
    e = _e(C_WARN); e.title = f"⚠️  {title}"
    if desc: e.description = desc; return e

def info(title, desc="", color=C_INFO):
    e = _e(color); e.title = title
    if desc: e.description = desc; return e

def threat(title, desc=""):
    e = _e(C_ACCENT); e.title = f"🚨  {title}"
    if desc: e.description = desc; return e

def _icon(embed, guild):
    if guild and guild.icon: embed.set_thumbnail(url=guild.icon.url)
    return embed

# ═══════════════════════════════════════════════════════════
#  OWNER-ONLY CHECKS
# ═══════════════════════════════════════════════════════════
class OwnerOnly(commands.CheckFailure): pass

def is_owner_or_wl(guild, uid):
    return uid == guild.owner_id or uid in gconf(guild.id)["whitelist"]

def owner_only():
    async def pred(ctx):
        if ctx.guild and ctx.author.id == ctx.guild.owner_id: return True
        raise OwnerOnly()
    return commands.check(pred)

def owner_or_wl():
    async def pred(ctx):
        if ctx.guild and is_owner_or_wl(ctx.guild, ctx.author.id): return True
        raise OwnerOnly()
    return commands.check(pred)

async def _sl_owner(i):
    if i.guild and i.user.id == i.guild.owner_id: return True
    await i.response.send_message(embed=bad("Owner Only","Only the **server owner** can use Guardian commands."), ephemeral=True)
    return False

async def _sl_owner_wl(i):
    if i.guild and is_owner_or_wl(i.guild, i.user.id): return True
    await i.response.send_message(embed=bad("Permission Denied","Only the server owner or a whitelisted user can do this."), ephemeral=True)
    return False

def slash_owner():    return app_commands.check(_sl_owner)
def slash_owner_wl(): return app_commands.check(_sl_owner_wl)

# ═══════════════════════════════════════════════════════════
#  CORE HELPERS
# ═══════════════════════════════════════════════════════════
def is_protected(gid): return gconf(gid)["enabled"] and not gconf(gid)["maintenance"]
def is_trusted_user(gid, uid): return uid in gconf(gid)["whitelist"]
def is_trusted_bot(gid, uid): return uid in gconf(gid)["trusted_bots"] or uid in KNOWN_TRUSTED_BOTS

async def audit_exec(guild, action, target_id=None):
    try:
        async for e in guild.audit_logs(limit=5, action=action):
            match = target_id is None or (e.target and e.target.id == target_id)
            if match and (datetime.now(timezone.utc)-e.created_at).total_seconds() < 15:
                return e.user
    except discord.Forbidden: pass
    return None

async def dm_owner(guild, embed):
    try:
        owner = guild.owner or await guild.fetch_member(guild.owner_id)
        await owner.send(embed=embed)
    except Exception: pass

async def log_and_dm(guild, title, desc, color=C_ACCENT):
    g = gconf(guild.id)
    e = discord.Embed(title=f"🛡️  {title}", description=desc, color=color, timestamp=datetime.utcnow())
    e.set_footer(text="Guardian Anti-Nuke")
    if guild.icon: e.set_thumbnail(url=guild.icon.url)
    if g["logs_channel"]:
        ch = guild.get_channel(g["logs_channel"])
        if ch:
            try: await ch.send(embed=e)
            except Exception: pass
    await dm_owner(guild, e)

async def automod_log(guild, title, desc):
    g = gconf(guild.id)
    am = g["automod"]
    e = discord.Embed(title=f"🤖  AutoMod — {title}", description=desc,
                      color=C_BLUE, timestamp=datetime.utcnow())
    e.set_footer(text="Guardian AutoMod")
    if guild.icon: e.set_thumbnail(url=guild.icon.url)
    log_ch = am.get("log_channel") or g.get("logs_channel")
    if log_ch:
        ch = guild.get_channel(log_ch)
        if ch:
            try: await ch.send(embed=e)
            except Exception: pass
    await dm_owner(guild, e)

def add_incident(guild, kind, executor, action, extra=""):
    g = gconf(guild.id)
    g["stats"]["incidents"] += 1
    g["stats"]["last_incident"] = datetime.utcnow().isoformat()
    if action not in ("none","failed_perms","failed"): g["stats"]["punished"] += 1
    g["incidents"].append({
        "id": str(uuid.uuid4())[:8], "kind": kind,
        "executor_id": executor.id if executor else None,
        "executor_name": str(executor) if executor else "Unknown",
        "action": action, "extra": extra, "at": datetime.utcnow().isoformat()
    })
    g["incidents"] = g["incidents"][-200:]; save()

async def punish(guild, member, reason):
    g = gconf(guild.id); mode = g["punishment"]
    try:
        m = guild.get_member(member.id) if not isinstance(member, discord.Member) else member
        if mode == "ban":
            await guild.ban(member, reason=reason, delete_message_days=0); return "banned"
        if mode == "kick" and m:
            await m.kick(reason=reason); return "kicked"
        if mode == "strip" and m:
            for r in [r for r in m.roles if r != guild.default_role and r < guild.me.top_role]:
                try: await m.remove_roles(r, reason=reason)
                except Exception: pass
            return "stripped"
        if mode == "quarantine" and m:
            qr = discord.utils.get(guild.roles, name="⛔ Quarantined")
            if not qr:
                qr = await guild.create_role(name="⛔ Quarantined",
                    permissions=discord.Permissions(0), reason="Guardian quarantine")
                for ch in guild.channels:
                    try: await ch.set_permissions(qr, send_messages=False, read_messages=False, connect=False)
                    except Exception: pass
            for r in [r for r in m.roles if r != guild.default_role and r < guild.me.top_role]:
                try: await m.remove_roles(r, reason=reason)
                except Exception: pass
            await m.add_roles(qr, reason=reason); return "quarantined"
    except discord.Forbidden: return "failed_perms"
    except Exception as ex: print(f"[punish] {ex}"); return "failed"
    return "none"

async def timeout_member(member, minutes, reason):
    try:
        until = datetime.now(timezone.utc) + timedelta(minutes=minutes)
        await member.timeout(until, reason=reason)
    except Exception: pass

# ═══════════════════════════════════════════════════════════
#  RESTORE
# ═══════════════════════════════════════════════════════════
async def restore_channels(guild, window):
    cutoff = time.time() - window - 2
    restored = []
    for snap in [s for s in deleted_channels_buf[guild.id] if s["deleted_at"] >= cutoff]:
        try:
            cat = guild.get_channel(snap["category_id"]) if snap["category_id"] else None
            if not cat and snap["category_name"]:
                cat = discord.utils.get(guild.categories, name=snap["category_name"])
            ow = {}
            for o in snap["overwrites"]:
                t = guild.get_role(o["target_id"]) if o["is_role"] else guild.get_member(o["target_id"])
                if t: ow[t] = discord.PermissionOverwrite.from_pair(
                    discord.Permissions(o["allow"]), discord.Permissions(o["deny"]))
            kw = dict(name=snap["name"], category=cat, overwrites=ow, reason="Guardian restore")
            tp = snap["type"]
            if   tp=="text":     new = await guild.create_text_channel(**kw, topic=snap["topic"], nsfw=snap["nsfw"], slowmode_delay=snap["slowmode"] or 0)
            elif tp=="voice":    new = await guild.create_voice_channel(**kw, bitrate=snap["bitrate"] or 64000, user_limit=snap["user_limit"] or 0)
            elif tp=="category": new = await guild.create_category(name=snap["name"], overwrites=ow, reason="Guardian restore")
            else:                new = await guild.create_text_channel(**kw)
            try: await new.edit(position=snap["position"])
            except Exception: pass
            restored.append(new.name)
        except Exception as ex: print(f"[restore_ch] {ex}")
    return restored

async def restore_roles(guild, window):
    cutoff = time.time() - window - 2
    restored = []
    for snap in [s for s in deleted_roles_buf[guild.id] if s["deleted_at"] >= cutoff]:
        try:
            r = await guild.create_role(
                name=snap["name"], permissions=discord.Permissions(snap["permissions"]),
                color=discord.Color(snap["color"]), hoist=snap["hoist"],
                mentionable=snap["mentionable"], reason="Guardian restore")
            restored.append(r.name)
        except Exception as ex: print(f"[restore_role] {ex}")
    return restored

# ═══════════════════════════════════════════════════════════
#  DETECTION ENGINE
# ═══════════════════════════════════════════════════════════
async def evaluate(guild, kind, executor, tkey, *, do_restore=False):
    if not is_protected(guild.id) or not executor: return
    g = gconf(guild.id)
    if not g["modules"].get(kind.split("_")[0], True): return
    if executor.bot and is_trusted_bot(guild.id, executor.id): return
    if is_trusted_user(guild.id, executor.id): return
    if executor.id in (guild.owner_id, bot.user.id): return

    count, window = g["limits"].get(tkey, [3, 5])
    record(tkey, guild.id, executor.id)
    cur = recent_count(tkey, guild.id, executor.id, window)
    if cur < count: return

    action = await punish(guild, executor, f"Guardian: {kind} ×{cur} in {window}s")
    restored = []
    if do_restore:
        if kind == "channels": restored = await restore_channels(guild, window)
        elif kind == "roles":  restored = await restore_roles(guild, window)
        if restored: g["stats"]["restored"] += len(restored); save()

    add_incident(guild, kind, executor, action,
                 extra=f"restored={len(restored)}" if restored else "")
    desc = (f"**Executor:** {executor.mention} (`{executor.id}`)\n"
            f"**Trigger:** `{kind}` — {cur} actions in {window}s\n"
            f"**Punishment:** `{action}`")
    if restored: desc += f"\n**Auto-Restored:** {', '.join(f'`{n}`' for n in restored[:8])}"
    await log_and_dm(guild, "THREAT NEUTRALIZED", desc, C_ACCENT)

# ═══════════════════════════════════════════════════════════
#  AUTOMOD ENGINE
# ═══════════════════════════════════════════════════════════
INVITE_RE  = re.compile(r"(discord\.gg|discord\.com/invite|discordapp\.com/invite)/[\w-]+", re.I)
ROBLOX_RE  = re.compile(r"roblox\.com/(games|share-links|game-pass|catalog|bundles|groups)/", re.I)
LINK_RE    = re.compile(r"https?://\S+", re.I)

async def _am_action(message, reason, violation_type):
    """Delete message, warn in chat, timeout 5 mins, log+DM owner."""
    try: await message.delete()
    except Exception: pass

    try:
        e = threat(f"AutoMod — {violation_type}",
            f"{message.author.mention} — your message was removed.\n"
            f"**Reason:** {reason}\n"
            "You have been **timed out for 5 minutes**.")
        if message.guild.icon: e.set_thumbnail(url=message.guild.icon.url)
        sent = await message.channel.send(embed=e)
        await asyncio.sleep(8)
        try: await sent.delete()
        except Exception: pass
    except Exception: pass

    await timeout_member(message.author, 5, f"AutoMod: {reason}")

    try:
        dm_e = bad(f"⚠️  AutoMod Warning — {violation_type}",
            f"Your message in **{message.guild.name}** was removed.\n"
            f"**Reason:** {reason}\n"
            "• Message deleted\n• 5 minute timeout applied\n\n"
            "Please follow the server rules.")
        await message.author.send(embed=dm_e)
    except Exception: pass

    await automod_log(message.guild, violation_type,
        f"**User:** {message.author.mention} (`{message.author.id}`)\n"
        f"**Channel:** {message.channel.mention}\n"
        f"**Reason:** {reason}\n"
        f"**Message snippet:** {message.content[:100]!r}")

async def run_automod(message: discord.Message):
    if not message.guild or message.author.bot: return
    g  = gconf(message.guild.id)
    am = g["automod"]
    if not am.get("enabled"): return

    member = message.author
    # Owner and admins always bypass AutoMod
    if member.id == message.guild.owner_id: return
    if member.guild_permissions.administrator: return
    if is_trusted_user(message.guild.id, member.id): return

    content  = message.content
    content_lower = content.lower()

    # ── Discord invite links ──────────────────────────────
    if am.get("block_invites") and INVITE_RE.search(content):
        await _am_action(message, "Discord server invite links are not allowed.", "Invite Link")
        return

    # ── Roblox game links ─────────────────────────────────
    if am.get("block_roblox") and ROBLOX_RE.search(content):
        await _am_action(message, "Roblox game links are not allowed.", "Roblox Link")
        return

    # ── All external links ────────────────────────────────
    if am.get("block_links") and LINK_RE.search(content):
        await _am_action(message, "External links are not allowed.", "External Link")
        return

    # ── Swear / bad word filter ───────────────────────────
    if am.get("anti_swear"):
        word_list = DEFAULT_SWEARS + am.get("custom_words", [])
        for word in word_list:
            pattern = re.compile(r'\b' + re.escape(word) + r'\b', re.I)
            if pattern.search(content_lower):
                await _am_action(message, f"Prohibited language: `{word}`", "Bad Word")
                return

    # ── Anti-spam (same user fast messages) ───────────────
    if am.get("anti_spam"):
        now = time.time()
        dq  = spam_tracker[message.guild.id][member.id]
        dq.append(now)
        window = am.get("spam_window", 5)
        cutoff = now - window
        recent = [t for t in dq if t >= cutoff]
        if len(recent) >= am.get("spam_threshold", 5):
            spam_tracker[message.guild.id][member.id].clear()
            await _am_action(message, f"Sending messages too fast ({len(recent)} in {window}s).", "Spam")
            return

    # ── Anti-mention spam ─────────────────────────────────
    if am.get("anti_mention"):
        total_mentions = len(message.mentions) + len(message.role_mentions)
        if message.mention_everyone: total_mentions += 2
        if total_mentions > am.get("mention_limit", 5):
            await _am_action(message, f"Too many mentions ({total_mentions}).", "Mention Spam")
            return

    # ── Anti-caps spam ────────────────────────────────────
    if am.get("anti_caps") and len(content) > 10:
        caps = sum(1 for c in content if c.isupper())
        pct  = (caps / max(len(content), 1)) * 100
        if pct >= am.get("caps_percent", 70):
            await _am_action(message, f"Too many capital letters ({int(pct)}%).", "Caps Spam")
            return

    # ── Anti-emoji spam ───────────────────────────────────
    if am.get("anti_emoji"):
        emoji_count = len(re.findall(r'[\U00010000-\U0010ffff]|<a?:\w+:\d+>', content))
        if emoji_count > am.get("emoji_limit", 10):
            await _am_action(message, f"Too many emojis ({emoji_count}).", "Emoji Spam")
            return

# ═══════════════════════════════════════════════════════════
#  ANTI-RAID
# ═══════════════════════════════════════════════════════════
JOIN_WINDOW = 10; JOIN_THRESHOLD = 8

@bot.event
async def on_member_join(member):
    g = gconf(member.guild.id)
    if not is_protected(member.guild.id): return
    now = time.time()
    g["join_log"].append(now)
    g["join_log"] = [t for t in g["join_log"] if now - t < JOIN_WINDOW]
    if len(g["join_log"]) >= JOIN_THRESHOLD and not g.get("raid_mode"):
        g["raid_mode"] = True; save()
        desc = (f"**{len(g['join_log'])} joins** in {JOIN_WINDOW}s detected.\n"
                "Server automatically locked down.\n"
                "Use `.antinuke raidmode off` to lift.")
        await log_and_dm(member.guild, "RAID DETECTED — AUTO LOCKDOWN", desc, C_ACCENT)
        for ch in member.guild.text_channels:
            try: await ch.set_permissions(member.guild.default_role, send_messages=False, reason="Guardian anti-raid")
            except Exception: pass

# ═══════════════════════════════════════════════════════════
#  GATEWAY EVENTS
# ═══════════════════════════════════════════════════════════
@bot.event
async def on_ready():
    print(f"✅  Guardian v5.0 — {bot.user} ({bot.user.id})")
    await bot.change_presence(activity=discord.Activity(
        type=discord.ActivityType.watching, name=".help | /help"))
    try:
        synced = await bot.tree.sync()
        print(f"✅  Synced {len(synced)} slash commands")
    except Exception as ex: print(f"[sync] {ex}")

@bot.event
async def on_guild_join(guild):
    e = discord.Embed(title="⚔️  Guardian Anti-Nuke  v5.0",
        description=f"Now protecting **{guild.name}**!\nGet set up in 60 seconds:",
        color=C_ACCENT, timestamp=datetime.utcnow())
    if guild.icon: e.set_thumbnail(url=guild.icon.url)
    e.add_field(name="1️⃣  Enable anti-nuke",   value="```\n.antinuke enable\n```", inline=False)
    e.add_field(name="2️⃣  Enable automod",      value="```\n.automod enable\n```",  inline=False)
    e.add_field(name="3️⃣  Set log channel",     value="```\n.antinuke logs #channel\n```", inline=False)
    e.add_field(name="4️⃣  Whitelist admins",    value="```\n.antinuke whitelist add @user\n```", inline=False)
    e.add_field(name="5️⃣  Trust bots",          value="```\n.antinuke bottrust add @bot\n```", inline=False)
    e.add_field(name="6️⃣  Protect roles",       value="```\n.antinuke pingguard add @role\n```", inline=False)
    e.add_field(name="7️⃣  Create backup",       value="```\n.antinuke backup create\n```", inline=False)
    e.add_field(name="📖  Full guide",           value="`.help` or `/help` — category button menu", inline=False)
    e.set_footer(text="Guardian Anti-Nuke  •  Owner only")
    try: await guild.owner.send(embed=e)
    except Exception:
        for ch in guild.text_channels:
            if ch.permissions_for(guild.me).send_messages:
                try: await ch.send(embed=e); break
                except Exception: continue

@bot.event
async def on_message(message):
    if not message.guild or message.author.bot:
        await bot.process_commands(message); return

    g = gconf(message.guild.id)

    # ── Ghost-ping tracking ───────────────────────────────
    if g["automod"].get("anti_ghostping") and g["automod"].get("enabled"):
        if message.mentions or message.role_mentions:
            ghost_tracker[message.guild.id][message.id] = {
                "author_id": message.author.id,
                "mentions":  [m.id for m in message.mentions],
                "roles":     [r.id for r in message.role_mentions],
                "ts":        time.time()
            }

    # ── Ping guard ────────────────────────────────────────
    if is_protected(message.guild.id) and g["modules"].get("pingguard"):
        member = message.author
        has_admin = member.guild_permissions.administrator
        exempt = (has_admin or member.id == message.guild.owner_id
                  or member.id in g["ping_exempt"]
                  or is_trusted_user(message.guild.id, member.id))
        if not exempt:
            protected = set(g["protected_roles"])
            pinged    = {r.id for r in message.role_mentions}
            blocked   = pinged & protected
            if blocked or (message.mention_everyone and protected):
                try: await message.delete()
                except Exception: pass
                await timeout_member(member, 10, "Guardian: unauthorized role ping")
                try:
                    we = threat("Unauthorized Ping",
                        f"{member.mention} you cannot ping protected roles.\n**Timeout: 10 minutes.**")
                    _icon(we, message.guild)
                    sent = await message.channel.send(embed=we)
                    await asyncio.sleep(8)
                    try: await sent.delete()
                    except Exception: pass
                except Exception: pass
                try:
                    dm_e = bad("⚠️  Warning",
                        f"You pinged a protected role in **{message.guild.name}**.\n"
                        "Message deleted + 10 min timeout.\nDon't do it again.")
                    await member.send(embed=dm_e)
                except Exception: pass
                rnames = [message.guild.get_role(r).name for r in blocked if message.guild.get_role(r)]
                if message.mention_everyone: rnames.append("@everyone/@here")
                await log_and_dm(message.guild, "PING GUARD TRIGGERED",
                    f"**User:** {member.mention}\n**Channel:** {message.channel.mention}\n"
                    f"**Pinged:** {', '.join(f'`{n}`' for n in rnames)}\n"
                    "**Action:** Deleted + 10min timeout + DM", C_WARN)
                add_incident(message.guild, "pingguard", member, "timeout+delete")
                return

    # ── AutoMod ───────────────────────────────────────────
    await run_automod(message)
    await bot.process_commands(message)

@bot.event
async def on_message_delete(message):
    """Ghost-ping detection."""
    if not message.guild or message.author.bot: return
    g = gconf(message.guild.id)
    if not g["automod"].get("anti_ghostping") or not g["automod"].get("enabled"): return
    data = ghost_tracker[message.guild.id].pop(message.id, None)
    if not data: return
    if time.time() - data["ts"] > 30: return  # only flag if deleted within 30s
    if not data["mentions"] and not data["roles"]: return
    member = message.guild.get_member(data["author_id"])
    if not member: return
    # Warn + timeout
    await timeout_member(member, 5, "Guardian AutoMod: ghost ping")
    try:
        e = threat("Ghost Ping Detected",
            f"{member.mention} sent and deleted a message with pings.\n**Timeout: 5 minutes.**")
        _icon(e, message.guild)
        sent = await message.channel.send(embed=e)
        await asyncio.sleep(8)
        try: await sent.delete()
        except Exception: pass
    except Exception: pass
    await automod_log(message.guild, "Ghost Ping",
        f"**User:** {member.mention} (`{member.id}`)\n"
        f"**Channel:** {message.channel.mention}\n"
        "**Action:** 5 min timeout + warning")

@bot.event
async def on_guild_channel_delete(channel):
    try: deleted_channels_buf[channel.guild.id].append(snapshot_channel(channel))
    except Exception as ex: print(f"[snap_ch] {ex}")
    ex = await audit_exec(channel.guild, discord.AuditLogAction.channel_delete, channel.id)
    await evaluate(channel.guild, "channels", ex, "channels", do_restore=True)

@bot.event
async def on_guild_channel_create(channel):
    ex = await audit_exec(channel.guild, discord.AuditLogAction.channel_create, channel.id)
    await evaluate(channel.guild, "channels", ex, "ch_create")

@bot.event
async def on_guild_role_delete(role):
    try: deleted_roles_buf[role.guild.id].append(snapshot_role(role))
    except Exception as ex: print(f"[snap_role] {ex}")
    ex = await audit_exec(role.guild, discord.AuditLogAction.role_delete, role.id)
    await evaluate(role.guild, "roles", ex, "roles", do_restore=True)

@bot.event
async def on_guild_role_create(role):
    ex = await audit_exec(role.guild, discord.AuditLogAction.role_create, role.id)
    await evaluate(role.guild, "roles", ex, "role_create")

@bot.event
async def on_member_ban(guild, user):
    ex = await audit_exec(guild, discord.AuditLogAction.ban, user.id)
    await evaluate(guild, "bans", ex, "bans")

@bot.event
async def on_member_remove(member):
    ex = await audit_exec(member.guild, discord.AuditLogAction.kick, member.id)
    if ex: await evaluate(member.guild, "kicks", ex, "kicks")

@bot.event
async def on_webhooks_update(channel):
    ex = await audit_exec(channel.guild, discord.AuditLogAction.webhook_create)
    await evaluate(channel.guild, "webhooks", ex, "webhooks")

@bot.event
async def on_guild_role_update(before, after):
    """Auto-derank: if someone gives a role Administrator without owner permission."""
    guild = after.guild
    if not is_protected(guild.id): return
    if not g_check := gconf(guild.id)["modules"].get("permissions", True): return
    if before.permissions.administrator == after.permissions.administrator: return
    if not after.permissions.administrator: return  # only care about gaining admin

    ex = await audit_exec(guild, discord.AuditLogAction.role_update, after.id)
    if not ex: return
    if ex.id in (guild.owner_id, bot.user.id): return
    if is_trusted_user(guild.id, ex.id): return

    # Revert the permission change
    try:
        new_perms = discord.Permissions(before.permissions.value)
        await after.edit(permissions=new_perms, reason="Guardian: unauthorized admin grant — reverted")
    except Exception: pass

    desc = (f"**Role:** `{after.name}` was given **Administrator** permission\n"
            f"**By:** {ex.mention} (`{ex.id}`)\n"
            "**Action:** Permission change **reverted** automatically")
    await log_and_dm(guild, "ADMIN GRANT REVERTED", desc, C_ACCENT)
    add_incident(guild, "perm_escalation", ex, "reverted")

@bot.event
async def on_member_update(before, after):
    """Detect if a member gives themselves admin via role add."""
    guild = after.guild
    if not is_protected(guild.id): return
    if not gconf(guild.id)["modules"].get("permissions", True): return
    before_admin = before.guild_permissions.administrator
    after_admin  = after.guild_permissions.administrator
    if before_admin or not after_admin: return  # only flag newly gained admin

    ex = await audit_exec(guild, discord.AuditLogAction.member_role_update, after.id)
    if not ex or ex.id in (guild.owner_id, bot.user.id, after.id): return
    if is_trusted_user(guild.id, ex.id): return

    # Strip the admin role(s) they gained
    new_roles  = set(after.roles) - set(before.roles)
    admin_roles = [r for r in new_roles if r.permissions.administrator]
    for r in admin_roles:
        try: await after.remove_roles(r, reason="Guardian: unauthorized admin self-grant")
        except Exception: pass

    desc = (f"**User:** {after.mention} (`{after.id}`) gained Administrator\n"
            f"**Via role(s):** {', '.join(f'`{r.name}`' for r in admin_roles)}\n"
            f"**Granted by:** {ex.mention}\n"
            "**Action:** Admin roles **removed** automatically")
    await log_and_dm(guild, "UNAUTHORIZED ADMIN — DERANKED", desc, C_ACCENT)
    add_incident(guild, "admin_selfgrant", ex, "deranked")

@bot.event
async def on_member_join(member):
    """Bot-add detection + anti-raid."""
    guild = member.guild
    g = gconf(guild.id)

    # Anti-raid
    if is_protected(guild.id):
        now = time.time()
        g["join_log"].append(now)
        g["join_log"] = [t for t in g["join_log"] if now - t < JOIN_WINDOW]
        if len(g["join_log"]) >= JOIN_THRESHOLD and not g.get("raid_mode"):
            g["raid_mode"] = True; save()
            await log_and_dm(guild, "RAID DETECTED — AUTO LOCKDOWN",
                f"**{len(g['join_log'])} joins** in {JOIN_WINDOW}s.\nServer locked down.",
                C_ACCENT)
            for ch in guild.text_channels:
                try: await ch.set_permissions(guild.default_role, send_messages=False, reason="Anti-raid")
                except Exception: pass

    # Bot-add detection
    if member.bot and is_protected(guild.id) and g["modules"].get("botadd", True):
        if is_trusted_bot(guild.id, member.id): return
        ex = await audit_exec(guild, discord.AuditLogAction.bot_add, member.id)
        if not ex or ex.id in (guild.owner_id, bot.user.id): return
        if is_trusted_user(guild.id, ex.id): return
        # Kick the unauthorized bot
        try: await member.kick(reason="Guardian: unauthorized bot added")
        except Exception: pass
        desc = (f"**Bot:** {member.mention} (`{member.id}`) — `{member.name}`\n"
                f"**Added by:** {ex.mention} (`{ex.id}`)\n"
                "**Action:** Bot **kicked** — not in trusted list\n"
                f"To allow this bot: `.antinuke bottrust add @{member.name}`")
        await log_and_dm(guild, "UNAUTHORIZED BOT KICKED", desc, C_ACCENT)
        add_incident(guild, "botadd", ex, "kicked_bot", extra=str(member.id))

@bot.event
async def on_guild_update(before, after):
    if not is_protected(after.id): return
    ex = await audit_exec(after, discord.AuditLogAction.guild_update)
    if not ex or ex.id in (after.owner_id, bot.user.id): return
    if is_trusted_user(after.id, ex.id): return
    changes = []
    if before.name != after.name: changes.append(f"Name: `{before.name}` → `{after.name}`")
    if before.icon != after.icon: changes.append("Server icon changed")
    if before.verification_level != after.verification_level:
        changes.append(f"Verification: `{before.verification_level}` → `{after.verification_level}`")
    if changes:
        await log_and_dm(after, "SERVER SETTINGS CHANGED",
            "\n".join(changes) + f"\n**By:** {ex.mention}", C_WARN)

@bot.event
async def on_command_error(ctx, error):
    if isinstance(error, OwnerOnly):
        e = bad("Owner Only", "Only the **server owner** can use Guardian commands.")
        _icon(e, ctx.guild); await ctx.send(embed=e); return
    if isinstance(error, (commands.CheckFailure, commands.CommandNotFound)): return
    if isinstance(error, commands.MissingRequiredArgument):
        await ctx.send(embed=bad("Missing Argument", f"Required: `{error.param.name}`\nType `.help`")); return
    if isinstance(error, commands.BadArgument):
        await ctx.send(embed=bad("Bad Argument", str(error))); return
    print(f"[cmd_error] {ctx.command}: {error}")
    await ctx.send(embed=bad("Error", str(error)))

# ═══════════════════════════════════════════════════════════
#  HELP — category buttons, dark theme, server icon
# ═══════════════════════════════════════════════════════════
HELP_CATS = {
    "core": {
        "label": "⚙️ Core", "color": C_INFO, "title": "⚙️  Core — Anti-Nuke",
        "fields": [
            ("`.antinuke enable/disable`",          "Enable or disable anti-nuke protection."),
            ("`.antinuke status`",                  "Full status overview with server icon."),
            ("`.antinuke config`",                  "Show all action thresholds."),
            ("`.antinuke stats`",                   "Incident count, punishments, restores."),
            ("`.antinuke incidents`",               "Last 10 incidents with full detail."),
            ("`.antinuke ping`",                    "Bot latency check."),
            ("`.antinuke maintenance on|off`",      "Pause/resume all checks."),
            ("`.antinuke module <name> on|off`",
             "Toggle: `channels` `roles` `bans` `kicks` `webhooks` `permissions` `guild` `botadd` `pingguard`"),
            ("`.antinuke punishment ban|kick|strip|quarantine`", "Set punishment mode."),
            ("`.antinuke limit <key> <count> <sec>`","Adjust a detection threshold."),
        ]
    },
    "protection": {
        "label": "🛡️ Protection", "color": C_ACCENT, "title": "🛡️  Protection Features",
        "fields": [
            ("**Auto-Derank**",
             "If anyone grants Administrator to a role or user without owner approval → instantly reverted + logged."),
            ("**Bot-Add Protection**",
             "Unknown bots are automatically kicked when added. Trust bots with `.antinuke bottrust add @bot`."),
            ("**Permission Watchdog**",
             "Monitors role permission escalations and alerts you."),
            ("**Server Settings Guard**",
             "Logs name, icon, and verification level changes immediately."),
            ("**Anti-Raid**",
             "Auto-lockdown fires at 8 joins in 10 seconds. Override with `.antinuke raidmode on|off`."),
            ("**Channel/Role Restore**",
             "Every deletion is snapshotted. On nuke trigger all deleted items are recreated with full permissions."),
        ]
    },
    "whitelist": {
        "label": "📋 Whitelist", "color": C_BLUE, "title": "📋  Whitelist & Trusted Bots",
        "fields": [
            ("`.antinuke whitelist add/remove/list @user`",
             "Whitelisted users bypass ALL anti-nuke checks.\n**Only the server owner can manage this.**"),
            ("`.antinuke bottrust add/remove/list @bot`",
             "Trusted bots bypass all checks.\n**Pre-trusted:** Tickety, Carl-bot, MEE6, Dyno, ProBot, Ticket Tool."),
            ("`.antinuke ignore add/remove/list #channel`",
             "Events from ignored channels don't count toward thresholds."),
        ]
    },
    "pingguard": {
        "label": "📣 Ping Guard", "color": C_WARN, "title": "📣  Ping Guard",
        "fields": [
            ("**How it works**",
             "Only **Administrator** permission users can ping protected roles.\n"
             "Violation → message deleted + 10 min timeout + DM warning + owner DM."),
            ("`.antinuke pingguard add/remove/list @role`",
             "Protect or unprotect a role from pings.\n*(Owner + whitelisted users only.)*"),
            ("`.antinuke pingguard exempt add/remove/list @user`",
             "Manually allow a user to ping protected roles."),
        ]
    },
    "automod": {
        "label": "🤖 AutoMod", "color": C_BLUE, "title": "🤖  AutoMod Commands",
        "fields": [
            ("`.automod enable / disable`",         "Turn AutoMod on or off."),
            ("`.automod status`",                   "Show all AutoMod settings."),
            ("`.automod logs #channel`",            "Set a separate AutoMod log channel."),
            ("**Filters (toggle on/off):**",
             "`.automod invites on|off` — Block Discord invite links\n"
             "`.automod roblox on|off` — Block Roblox game links\n"
             "`.automod links on|off` — Block ALL external links\n"
             "`.automod swear on|off` — Bad word filter\n"
             "`.automod spam on|off` — Message spam filter\n"
             "`.automod mentions on|off` — Mention spam filter\n"
             "`.automod caps on|off` — Caps spam filter\n"
             "`.automod emoji on|off` — Emoji spam filter\n"
             "`.automod ghostping on|off` — Ghost ping detection"),
            ("**Thresholds:**",
             "`.automod spamcount <n>` — Messages before spam trigger (default 5)\n"
             "`.automod spamwindow <sec>` — Time window for spam (default 5s)\n"
             "`.automod mentionlimit <n>` — Max mentions per message (default 5)\n"
             "`.automod capspercent <n>` — Caps % to trigger (default 70)\n"
             "`.automod emojilimit <n>` — Max emojis per message (default 10)"),
            ("**Custom word list:**",
             "`.automod words add <word>` — Add a banned word\n"
             "`.automod words remove <word>` — Remove a banned word\n"
             "`.automod words list` — Show all custom banned words"),
        ]
    },
    "emergency": {
        "label": "🚨 Emergency", "color": C_BAD, "title": "🚨  Emergency Commands",
        "fields": [
            ("`.antinuke lockdown`",                "Lock all text channels instantly."),
            ("`.antinuke unlock`",                  "Lift lockdown."),
            ("`.antinuke raidmode on|off`",         "Manually trigger/lift raid mode."),
            ("`.antinuke massban @u1 @u2 …`",       "Ban up to 10 users at once."),
            ("`.antinuke unban <user_id>`",          "Unban a user by ID."),
            ("`.antinuke purge <1-100>`",            "Delete messages from current channel."),
            ("`.antinuke restore last`",             "Restore all deletions from last 60s."),
            ("`.antinuke restore channel <name>`",   "Restore a specific channel by name."),
            ("`.antinuke restore role <name>`",      "Restore a specific role by name."),
        ]
    },
    "backup": {
        "label": "💾 Backup", "color": C_PURPLE, "title": "💾  Backup System",
        "fields": [
            ("`.antinuke backup create`",            "Snapshot all channels and roles."),
            ("`.antinuke backup list`",              "List all saved backups with IDs."),
            ("`.antinuke backup restore <id>`",      "Recreate missing items from a backup."),
            ("`.antinuke backup delete <id>`",       "Delete a saved backup."),
            ("**Auto-restore**",
             "Every nuke attempt auto-restores deleted channels and roles with full permission overwrites."),
            ("`.antinuke logs #channel`",            "Set the incident log channel."),
            ("`.antinuke logs disable`",             "Disable incident logging."),
        ]
    },
}

def build_help_embed(cat_key, guild=None):
    cat = HELP_CATS[cat_key]
    e   = discord.Embed(title=cat["title"], color=cat["color"], timestamp=datetime.utcnow())
    for name, value in cat["fields"]:
        e.add_field(name=name, value=value, inline=False)
    e.set_footer(text="Guardian Anti-Nuke v5.0  •  Owner only  •  Prefix: .  •  Slash: /")
    if guild and guild.icon: e.set_thumbnail(url=guild.icon.url)
    return e

class HelpView(discord.ui.View):
    def __init__(self, guild=None):
        super().__init__(timeout=180)
        self.guild = guild
        for key, cat in HELP_CATS.items():
            style = (discord.ButtonStyle.danger
                     if key in ("emergency","pingguard") else discord.ButtonStyle.secondary)
            btn = discord.ui.Button(label=cat["label"], style=style, custom_id=f"hv_{key}")
            btn.callback = self._cb(key)
            self.add_item(btn)

    def _cb(self, key):
        async def callback(interaction):
            await interaction.response.edit_message(
                embed=build_help_embed(key, self.guild), view=self)
        return callback

    async def on_timeout(self):
        for c in self.children: c.disabled = True

@bot.command(name="help")
@owner_only()
async def prefix_help(ctx):
    await ctx.send(embed=build_help_embed("core", ctx.guild), view=HelpView(ctx.guild))

@bot.tree.command(name="help", description="Show all Guardian commands")
@slash_owner()
async def slash_help(interaction):
    await interaction.response.send_message(
        embed=build_help_embed("core", interaction.guild),
        view=HelpView(interaction.guild), ephemeral=True)

# ═══════════════════════════════════════════════════════════
#  .antinuke COMMANDS
# ═══════════════════════════════════════════════════════════
@bot.group(name="antinuke", aliases=["an"], invoke_without_command=True)
@owner_only()
async def antinuke(ctx):
    await ctx.send(embed=build_help_embed("core", ctx.guild), view=HelpView(ctx.guild))

# ── Core ──────────────────────────────────────────────────
@antinuke.command(name="ping")
@owner_only()
async def an_ping(ctx):
    lat = round(bot.latency * 1000)
    e = info("🏓  Pong!", f"**Latency:** `{lat}ms`",
             C_OK if lat < 100 else C_WARN if lat < 200 else C_BAD)
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="enable")
@owner_only()
async def an_enable(ctx):
    gconf(ctx.guild.id)["enabled"] = True; save()
    e = ok("Protection Enabled",
        f"🛡️ **{ctx.guild.name}** is now protected.\n\n"
        "**Next steps:**\n"
        "› `.automod enable` — enable AutoMod\n"
        "› `.antinuke logs #channel` — set log channel\n"
        "› `.antinuke whitelist add @admin` — whitelist admins\n"
        "› `.antinuke bottrust add @bot` — trust bots\n"
        "› `.antinuke pingguard add @role` — protect roles\n"
        "› `.antinuke backup create` — take a backup")
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="disable")
@owner_only()
async def an_disable(ctx):
    gconf(ctx.guild.id)["enabled"] = False; save()
    e = bad("Protection Disabled",
        "Anti-nuke is **off**. Re-enable: `.antinuke enable`")
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="status")
@owner_only()
async def an_status(ctx):
    g = gconf(ctx.guild.id); on = g["enabled"]
    am = g["automod"]
    e  = discord.Embed(title="🛡️  Guardian Status",
                       color=C_OK if on else C_BAD, timestamp=datetime.utcnow())
    e.add_field(name="Anti-Nuke",   value="✅ ON" if on else "❌ OFF")
    e.add_field(name="AutoMod",     value="✅ ON" if am.get("enabled") else "❌ OFF")
    e.add_field(name="Maintenance", value="🟡" if g["maintenance"] else "⚪")
    e.add_field(name="Raid Mode",   value="🚨" if g.get("raid_mode") else "⚪")
    e.add_field(name="Punishment",  value=f"`{g['punishment']}`")
    e.add_field(name="Log Channel", value=f"<#{g['logs_channel']}>" if g["logs_channel"] else "Not set")
    e.add_field(name="Ping Guard",  value=f"🟢 {len(g['protected_roles'])} role(s) protected")
    e.add_field(name="Whitelisted", value=str(len(g["whitelist"])))
    e.add_field(name="Trusted Bots",value=str(len(g["trusted_bots"]) + len(KNOWN_TRUSTED_BOTS)))
    e.add_field(name="Incidents",   value=str(g["stats"]["incidents"]))
    e.add_field(name="Backups",     value=str(len(g["backups"])))
    mods = "  ".join(f"{'🟢' if v else '🔴'}`{k}`" for k, v in g["modules"].items())
    e.add_field(name="Modules", value=mods, inline=False)
    am_status = ("🟢 invites  " if am.get("block_invites") else "🔴 invites  ") + \
                ("🟢 roblox  " if am.get("block_roblox")  else "🔴 roblox  ") + \
                ("🟢 swear  "  if am.get("anti_swear")    else "🔴 swear  ") + \
                ("🟢 spam  "   if am.get("anti_spam")     else "🔴 spam  ") + \
                ("🟢 mentions  "if am.get("anti_mention") else "🔴 mentions  ") + \
                ("🟢 caps  "   if am.get("anti_caps")     else "🔴 caps  ") + \
                ("🟢 emoji  "  if am.get("anti_emoji")    else "🔴 emoji  ") + \
                ("🟢 ghostping"if am.get("anti_ghostping")else "🔴 ghostping")
    e.add_field(name="AutoMod Filters", value=am_status, inline=False)
    e.set_footer(text=FOOTER); _icon(e, ctx.guild)
    await ctx.send(embed=e)

@antinuke.command(name="config")
@owner_only()
async def an_config(ctx):
    g = gconf(ctx.guild.id)
    e = info("⚙️  Thresholds",
             "Punishment fires when **count** actions happen within **window** seconds.")
    for k, (c, w) in g["limits"].items():
        e.add_field(name=f"`{k}`", value=f"{c} / {w}s")
    e.set_footer(text="Change: .antinuke limit <key> <count> <seconds>")
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="stats")
@owner_only()
async def an_stats(ctx):
    g = gconf(ctx.guild.id)
    e = info("📊  Statistics", color=C_GOLD)
    e.add_field(name="Incidents", value=str(g["stats"]["incidents"]))
    e.add_field(name="Punished",  value=str(g["stats"]["punished"]))
    e.add_field(name="Restored",  value=str(g["stats"].get("restored", 0)))
    last = g["stats"]["last_incident"]
    e.add_field(name="Last Incident", value=last[:19] if last else "None", inline=False)
    recent = g["incidents"][-5:]
    if recent:
        e.add_field(name="Recent", inline=False,
            value="\n".join(f"`{i['at'][:19]}`  **{i['kind']}** — {i['executor_name']} → `{i['action']}`"
                            for i in reversed(recent)))
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="incidents")
@owner_only()
async def an_incidents(ctx):
    g = gconf(ctx.guild.id); recent = g["incidents"][-10:]
    if not recent:
        return await ctx.send(embed=info("📋  Incidents", "No incidents yet.", C_INFO))
    lines = [f"**[{i['id']}]** `{i['at'][:19]}`\n"
             f"  `{i['kind']}` | {i['executor_name']} | `{i['action']}`"
             + (f" | {i['extra']}" if i.get('extra') else "")
             for i in reversed(recent)]
    e = info("📋  Last 10 Incidents", "\n\n".join(lines), C_INFO)
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="maintenance")
@owner_only()
async def an_maintenance(ctx, state: str):
    on = state.lower() in ("on","true","1","yes")
    gconf(ctx.guild.id)["maintenance"] = on; save()
    e = warn("Maintenance ON","All checks paused.") if on else ok("Maintenance OFF","Checks resumed.")
    _icon(e, ctx.guild); await ctx.send(embed=e)

@antinuke.command(name="module")
@owner_only()
async def an_module(ctx, name: str, state: str):
    g = gconf(ctx.guild.id)
    if name not in g["modules"]:
        return await ctx.send(embed=bad("Unknown Module",
            f"Available: `{'` `'.join(g['modules'].keys())}`"))
    g["modules"][name] = state.lower() in ("on","true","1","yes"); save()
    s = "🟢 enabled" if g["modules"][name] else "🔴 disabled"
    await ctx.send(embed=ok("Module Updated", f"`{name}` → {s}"))

@antinuke.command(name="punishment")
@owner_only()
async def an_punishment(ctx, mode: str):
    modes = {"ban":"Permanently banned.","kick":"Kicked (can rejoin).",
             "strip":"All roles stripped.","quarantine":"Quarantined with zero perms."}
    if mode not in modes:
        return await ctx.send(embed=bad("Invalid","Options: `ban` `kick` `strip` `quarantine`"))
    gconf(ctx.guild.id)["punishment"] = mode; save()
    await ctx.send(embed=ok(f"Punishment → {mode.capitalize()}", modes[mode]))

@antinuke.command(name="limit")
@owner_only()
async def an_limit(ctx, key: str, count: int, seconds: int):
    g = gconf(ctx.guild.id)
    if key not in g["limits"]:
        return await ctx.send(embed=bad("Invalid Key",
            f"Options: `{'` `'.join(g['limits'].keys())}`"))
    if count < 1 or seconds < 1:
        return await ctx.send(embed=bad("Invalid","Both must be ≥ 1."))
    g["limits"][key] = [count, seconds]; save()
    await ctx.send(embed=ok("Threshold Updated",
        f"`{key}` → **{count}** actions in **{seconds}s**"))

@antinuke.command(name="logs")
@owner_only()
async def an_logs(ctx, *, channel=None):
    g = gconf(ctx.guild.id)
    if str(channel).lower() == "disable":
        g["logs_channel"] = None; save()
        return await ctx.send(embed=ok("Logging Disabled"))
    if not ctx.message.channel_mentions:
        return await ctx.send(embed=bad("Missing Channel",
            "Example: `.antinuke logs #mod-log`"))
    ch = ctx.message.channel_mentions[0]
    g["logs_channel"] = ch.id; save()
    await ctx.send(embed=ok("Log Channel Set", f"Incidents → {ch.mention}"))

# ── Whitelist ─────────────────────────────────────────────
@antinuke.group(name="whitelist", invoke_without_command=True)
@owner_only()
async def an_wl(ctx):
    await ctx.send(embed=info("Whitelist",
        "`.antinuke whitelist add/remove/list @user`\n"
        "Only the **server owner** can manage this.", C_INFO))

@an_wl.command(name="add")
async def wl_add(ctx, member: discord.Member):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can manage the whitelist."))
    g = gconf(ctx.guild.id)
    if member.id not in g["whitelist"]: g["whitelist"].append(member.id); save()
    await ctx.send(embed=ok("Whitelisted", f"{member.mention} bypasses all anti-nuke checks."))

@an_wl.command(name="remove")
async def wl_remove(ctx, member: discord.Member):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can manage the whitelist."))
    g = gconf(ctx.guild.id)
    if member.id in g["whitelist"]: g["whitelist"].remove(member.id); save()
    await ctx.send(embed=ok("Removed", f"{member.mention} is now monitored."))

@an_wl.command(name="list")
async def wl_list(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can view the whitelist."))
    g = gconf(ctx.guild.id)
    entries = "\n".join(f"• <@{i}>" for i in g["whitelist"]) or "No whitelisted users."
    await ctx.send(embed=info("📋  Whitelist", entries, C_INFO))

# ── Trusted Bots ──────────────────────────────────────────
@antinuke.group(name="bottrust", invoke_without_command=True)
@owner_only()
async def an_bt(ctx):
    await ctx.send(embed=info("Bottrust",
        "`.antinuke bottrust add/remove/list @bot`", C_INFO))

@an_bt.command(name="add")
async def bt_add(ctx, member: discord.Member):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can manage trusted bots."))
    if not member.bot:
        return await ctx.send(embed=bad("Not a Bot", f"{member.mention} is not a bot."))
    g = gconf(ctx.guild.id)
    if member.id not in g["trusted_bots"]: g["trusted_bots"].append(member.id); save()
    await ctx.send(embed=ok("Bot Trusted", f"🤖 {member.mention} — won't trigger anti-nuke."))

@an_bt.command(name="remove")
async def bt_remove(ctx, member: discord.Member):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can manage trusted bots."))
    g = gconf(ctx.guild.id)
    if member.id in g["trusted_bots"]: g["trusted_bots"].remove(member.id); save()
    await ctx.send(embed=ok("Removed", f"{member.mention} removed from trusted bots."))

@an_bt.command(name="list")
async def bt_list(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Only the server owner can view trusted bots."))
    g = gconf(ctx.guild.id)
    all_ids = set(g["trusted_bots"]) | KNOWN_TRUSTED_BOTS
    await ctx.send(embed=info("🤖  Trusted Bots",
        "\n".join(f"• <@{i}>" for i in all_ids) or "None.", C_INFO))

# ── Ping Guard ────────────────────────────────────────────
@antinuke.group(name="pingguard", invoke_without_command=True)
@owner_or_wl()
async def an_pg(ctx):
    await ctx.send(embed=info("Ping Guard",
        "`.antinuke pingguard add/remove/list @role`\n"
        "`.antinuke pingguard exempt add/remove/list @user`", C_INFO))

@an_pg.command(name="add")
async def pg_add(ctx, role: discord.Role):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    if role.id not in g["protected_roles"]: g["protected_roles"].append(role.id); save()
    await ctx.send(embed=ok("Role Protected",
        f"{role.mention} is protected.\nOnly **Administrators** can ping it."))

@an_pg.command(name="remove")
async def pg_remove(ctx, role: discord.Role):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    if role.id in g["protected_roles"]: g["protected_roles"].remove(role.id); save()
    await ctx.send(embed=ok("Unprotected", f"{role.mention} can now be pinged freely."))

@an_pg.command(name="list")
async def pg_list(ctx):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    roles = [ctx.guild.get_role(r) for r in g["protected_roles"] if ctx.guild.get_role(r)]
    await ctx.send(embed=info("📣  Protected Roles",
        "\n".join(f"• {r.mention}" for r in roles) or "None.", C_WARN))

@an_pg.group(name="exempt", invoke_without_command=True)
async def pg_ex(ctx):
    await ctx.send(embed=info("Ping Exempt",
        "`.antinuke pingguard exempt add/remove/list @user`", C_INFO))

@pg_ex.command(name="add")
async def pgex_add(ctx, member: discord.Member):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    if member.id not in g["ping_exempt"]: g["ping_exempt"].append(member.id); save()
    await ctx.send(embed=ok("Exempted", f"{member.mention} can ping protected roles."))

@pg_ex.command(name="remove")
async def pgex_remove(ctx, member: discord.Member):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    if member.id in g["ping_exempt"]: g["ping_exempt"].remove(member.id); save()
    await ctx.send(embed=ok("Removed", f"{member.mention} exemption removed."))

@pg_ex.command(name="list")
async def pgex_list(ctx):
    if not is_owner_or_wl(ctx.guild, ctx.author.id):
        return await ctx.send(embed=bad("Permission Denied","Owner or whitelisted only."))
    g = gconf(ctx.guild.id)
    await ctx.send(embed=info("📣  Ping Exempts",
        "\n".join(f"• <@{i}>" for i in g["ping_exempt"]) or "None.", C_INFO))

# ── Ignore ────────────────────────────────────────────────
@antinuke.group(name="ignore", invoke_without_command=True)
@owner_only()
async def an_ignore(ctx):
    await ctx.send(embed=info("Ignore",
        "`.antinuke ignore add/remove/list #channel`", C_INFO))

@an_ignore.command(name="add")
async def ig_add(ctx, channel: discord.TextChannel):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g = gconf(ctx.guild.id)
    if channel.id not in g["ignored_channels"]: g["ignored_channels"].append(channel.id); save()
    await ctx.send(embed=ok("Ignored", f"{channel.mention} excluded from thresholds."))

@an_ignore.command(name="remove")
async def ig_remove(ctx, channel: discord.TextChannel):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g = gconf(ctx.guild.id)
    if channel.id in g["ignored_channels"]: g["ignored_channels"].remove(channel.id); save()
    await ctx.send(embed=ok("Unignored", f"{channel.mention} is monitored again."))

@an_ignore.command(name="list")
async def ig_list(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g = gconf(ctx.guild.id)
    await ctx.send(embed=info("🔇  Ignored",
        "\n".join(f"• <#{i}>" for i in g["ignored_channels"]) or "None.", C_INFO))

# ── Emergency ─────────────────────────────────────────────
@antinuke.command(name="lockdown")
@owner_only()
async def an_lockdown(ctx):
    msg = await ctx.send(embed=warn("Lockdown","Locking all channels…"))
    failed = 0
    for ch in ctx.guild.text_channels:
        try: await ch.set_permissions(ctx.guild.default_role, send_messages=False, reason="Guardian lockdown")
        except Exception: failed += 1
    total = len(ctx.guild.text_channels)
    e = discord.Embed(title="🔒  LOCKDOWN ACTIVE",
        description=f"**{total-failed}/{total}** channels locked." + (f"\n⚠️ {failed} failed." if failed else ""),
        color=C_BAD, timestamp=datetime.utcnow())
    e.set_footer(text=FOOTER); _icon(e, ctx.guild)
    await msg.edit(embed=e)

@antinuke.command(name="unlock")
@owner_only()
async def an_unlock(ctx):
    msg = await ctx.send(embed=warn("Unlock","Lifting lockdown…"))
    for ch in ctx.guild.text_channels:
        try: await ch.set_permissions(ctx.guild.default_role, send_messages=None, reason="Guardian unlock")
        except Exception: pass
    await msg.edit(embed=ok("Lockdown Lifted","All channels unlocked."))

@antinuke.command(name="raidmode")
@owner_only()
async def an_raidmode(ctx, state: str):
    on = state.lower() in ("on","true","1","yes")
    g  = gconf(ctx.guild.id); g["raid_mode"] = on; save()
    if on:
        for ch in ctx.guild.text_channels:
            try: await ch.set_permissions(ctx.guild.default_role, send_messages=False, reason="Raid mode")
            except Exception: pass
        await ctx.send(embed=threat("Raid Mode ON","Server locked. `.antinuke raidmode off` to lift."))
    else:
        for ch in ctx.guild.text_channels:
            try: await ch.set_permissions(ctx.guild.default_role, send_messages=None, reason="Raid mode off")
            except Exception: pass
        await ctx.send(embed=ok("Raid Mode OFF","Server unlocked."))

@antinuke.command(name="massban")
@owner_only()
async def an_massban(ctx, *members: discord.Member):
    if not members: return await ctx.send(embed=bad("Usage","`.antinuke massban @u1 @u2 …` (max 10)"))
    if len(members) > 10: return await ctx.send(embed=bad("Too Many","Max 10 users."))
    msg = await ctx.send(embed=warn("Mass Ban",f"Banning {len(members)} user(s)…"))
    banned, failed = [], []
    for m in members:
        try: await ctx.guild.ban(m, reason=f"Mass ban by {ctx.author}", delete_message_days=0); banned.append(str(m))
        except Exception: failed.append(str(m))
    desc = f"✅ Banned: {', '.join(banned) or 'none'}"
    if failed: desc += f"\n❌ Failed: {', '.join(failed)}"
    e = ok("Mass Ban Complete", desc); _icon(e, ctx.guild)
    await msg.edit(embed=e)
    await log_and_dm(ctx.guild, "MASS BAN",
        f"**By:** {ctx.author.mention}\n**Banned:** {', '.join(banned)}", C_BAD)

@antinuke.command(name="unban")
@owner_only()
async def an_unban(ctx, user_id: int):
    try:
        u = await bot.fetch_user(user_id)
        await ctx.guild.unban(u, reason=f"Unbanned by {ctx.author}")
        await ctx.send(embed=ok("Unbanned", f"**{u}** (`{user_id}`) unbanned."))
    except discord.NotFound: await ctx.send(embed=bad("Not Found",f"No banned user with ID `{user_id}`."))
    except Exception as ex: await ctx.send(embed=bad("Error", str(ex)))

@antinuke.command(name="purge")
@owner_only()
async def an_purge(ctx, amount: int):
    if not 1 <= amount <= 100:
        return await ctx.send(embed=bad("Invalid","Must be 1–100."))
    deleted = await ctx.channel.purge(limit=amount + 1)
    msg = await ctx.send(embed=ok("Purge Complete", f"Deleted **{len(deleted)-1}** message(s)."))
    await asyncio.sleep(5)
    try: await msg.delete()
    except Exception: pass

# ── Restore ───────────────────────────────────────────────
@antinuke.group(name="restore", invoke_without_command=True)
@owner_only()
async def an_restore(ctx):
    await ctx.send(embed=info("Restore",
        "`.antinuke restore last`\n"
        "`.antinuke restore channel <name>`\n"
        "`.antinuke restore role <name>`", C_INFO))

@an_restore.command(name="last")
async def restore_last(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    msg = await ctx.send(embed=info("♻️  Restoring…","Checking last 60 seconds.", C_PURPLE))
    ch_r   = await restore_channels(ctx.guild, 60)
    role_r = await restore_roles(ctx.guild, 60)
    desc = f"Restored **{len(ch_r)}** channel(s) and **{len(role_r)}** role(s)."
    if ch_r:   desc += f"\n**Channels:** {', '.join(f'`{n}`' for n in ch_r)}"
    if role_r: desc += f"\n**Roles:** {', '.join(f'`{n}`' for n in role_r)}"
    if not ch_r and not role_r: desc = "Nothing to restore in the last 60 seconds."
    await msg.edit(embed=ok("Restore Complete", desc))

@an_restore.command(name="channel")
async def restore_ch(ctx, *, name: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    buf  = list(deleted_channels_buf[ctx.guild.id])
    snap = next((s for s in reversed(buf) if s["name"].lower()==name.lower()), None)
    if not snap: return await ctx.send(embed=bad("Not Found",f"No snapshot for `{name}`."))
    snap["deleted_at"] = time.time()
    r = await restore_channels(ctx.guild, 5)
    await ctx.send(embed=ok("Restored",f"Recreated `{', '.join(r)}`.") if r
                   else bad("Failed","Check bot permissions."))

@an_restore.command(name="role")
async def restore_rl(ctx, *, name: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    buf  = list(deleted_roles_buf[ctx.guild.id])
    snap = next((s for s in reversed(buf) if s["name"].lower()==name.lower()), None)
    if not snap: return await ctx.send(embed=bad("Not Found",f"No snapshot for `{name}`."))
    snap["deleted_at"] = time.time()
    r = await restore_roles(ctx.guild, 5)
    await ctx.send(embed=ok("Restored",f"Recreated `{', '.join(r)}`.") if r
                   else bad("Failed","Check bot permissions."))

# ── Backups ───────────────────────────────────────────────
@antinuke.group(name="backup", invoke_without_command=True)
@owner_only()
async def an_bk(ctx):
    await ctx.send(embed=info("Backup",
        "`.antinuke backup create/list/restore <id>/delete <id>`", C_INFO))

@an_bk.command(name="create")
async def bk_create(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g   = gconf(ctx.guild.id); bid = str(uuid.uuid4())[:8]
    snap = {
        "at": datetime.utcnow().isoformat(), "name": ctx.guild.name,
        "roles": [{"name":r.name,"perms":r.permissions.value,"color":r.color.value,
                   "hoist":r.hoist,"mentionable":r.mentionable}
                  for r in ctx.guild.roles if not r.managed and r != ctx.guild.default_role],
        "channels": [{"name":c.name,"type":str(c.type),
                      "category":c.category.name if c.category else None,"position":c.position}
                     for c in ctx.guild.channels]
    }
    g["backups"][bid] = snap; save()
    await ctx.send(embed=ok("Backup Created",
        f"**ID:** `{bid}`\n{len(snap['channels'])} channels / {len(snap['roles'])} roles\n"
        f"Restore: `.antinuke backup restore {bid}`"))

@an_bk.command(name="list")
async def bk_list(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g = gconf(ctx.guild.id)
    if not g["backups"]:
        return await ctx.send(embed=info("📂  Backups","No backups yet.", C_INFO))
    lines = "\n".join(
        f"• `{bid}` — {b['at'][:19]}  ({len(b['channels'])} ch / {len(b['roles'])} roles)"
        for bid, b in g["backups"].items())
    await ctx.send(embed=info("📂  Backups", lines, C_PURPLE))

@an_bk.command(name="restore")
async def bk_restore(ctx, bid: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g    = gconf(ctx.guild.id); snap = g["backups"].get(bid)
    if not snap: return await ctx.send(embed=bad("Not Found",f"No backup `{bid}`."))
    msg  = await ctx.send(embed=info("♻️  Restoring…",f"Backup `{bid}`…",C_PURPLE))
    er   = {r.name for r in ctx.guild.roles}; cr = 0
    for r in snap["roles"]:
        if r["name"] not in er:
            try:
                await ctx.guild.create_role(name=r["name"],
                    permissions=discord.Permissions(r["perms"]),
                    color=discord.Color(r["color"]),hoist=r["hoist"],
                    mentionable=r.get("mentionable",False),reason=f"Backup {bid}")
                cr += 1
            except Exception: pass
    ec  = {c.name for c in ctx.guild.channels}; cc = 0
    for c in snap["channels"]:
        if c["name"] not in ec:
            try:
                if c["type"]=="voice": await ctx.guild.create_voice_channel(c["name"],reason=f"Backup {bid}")
                else:                  await ctx.guild.create_text_channel(c["name"], reason=f"Backup {bid}")
                cc += 1
            except Exception: pass
    await msg.edit(embed=ok("Restored",f"**{cc}** channels and **{cr}** roles recreated from `{bid}`."))

@an_bk.command(name="delete")
async def bk_delete(ctx, bid: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    g = gconf(ctx.guild.id)
    if bid not in g["backups"]: return await ctx.send(embed=bad("Not Found",f"No backup `{bid}`."))
    del g["backups"][bid]; save()
    await ctx.send(embed=ok("Deleted",f"Backup `{bid}` removed."))

# ═══════════════════════════════════════════════════════════
#  .automod COMMANDS
# ═══════════════════════════════════════════════════════════
@bot.group(name="automod", aliases=["am"], invoke_without_command=True)
@owner_only()
async def automod(ctx):
    await ctx.send(embed=build_help_embed("automod", ctx.guild), view=HelpView(ctx.guild))

@automod.command(name="enable")
@owner_only()
async def am_enable(ctx):
    gconf(ctx.guild.id)["automod"]["enabled"] = True; save()
    await ctx.send(embed=ok("AutoMod Enabled",
        "AutoMod is now **active**.\n\n"
        "**Active filters by default:**\n"
        "🟢 Discord invite links\n🟢 Roblox game links\n🟢 Bad word filter\n"
        "🟢 Spam detection\n🟢 Mention spam\n🟢 Caps spam\n🟢 Emoji spam\n🟢 Ghost ping\n\n"
        "Violators: message deleted + warn + 5 min timeout + DM warning + owner DM.\n"
        "Use `.automod status` to see all settings."))

@automod.command(name="disable")
@owner_only()
async def am_disable(ctx):
    gconf(ctx.guild.id)["automod"]["enabled"] = False; save()
    await ctx.send(embed=bad("AutoMod Disabled","Use `.automod enable` to re-enable."))

@automod.command(name="status")
@owner_only()
async def am_status(ctx):
    am = gconf(ctx.guild.id)["automod"]
    e  = discord.Embed(title="🤖  AutoMod Status",
                       color=C_OK if am.get("enabled") else C_BAD,
                       timestamp=datetime.utcnow())
    e.add_field(name="Status",      value="✅ ON" if am.get("enabled") else "❌ OFF")
    e.add_field(name="Log Channel", value=f"<#{am['log_channel']}>" if am.get("log_channel") else "Same as main logs")
    e.add_field(name="Discord Invites", value="🟢" if am.get("block_invites")  else "🔴")
    e.add_field(name="Roblox Links",    value="🟢" if am.get("block_roblox")   else "🔴")
    e.add_field(name="All Links",       value="🟢" if am.get("block_links")    else "🔴")
    e.add_field(name="Bad Words",       value="🟢" if am.get("anti_swear")     else "🔴")
    e.add_field(name="Spam",            value=f"🟢 {am.get('spam_threshold',5)} msgs/{am.get('spam_window',5)}s" if am.get("anti_spam") else "🔴")
    e.add_field(name="Mention Spam",    value=f"🟢 max {am.get('mention_limit',5)}" if am.get("anti_mention") else "🔴")
    e.add_field(name="Caps Spam",       value=f"🟢 >{am.get('caps_percent',70)}%" if am.get("anti_caps") else "🔴")
    e.add_field(name="Emoji Spam",      value=f"🟢 max {am.get('emoji_limit',10)}" if am.get("anti_emoji") else "🔴")
    e.add_field(name="Ghost Ping",      value="🟢" if am.get("anti_ghostping") else "🔴")
    cw = am.get("custom_words",[])
    e.add_field(name="Custom Words",    value=f"{len(cw)} word(s) — use `.automod words list`", inline=False)
    e.set_footer(text=FOOTER); _icon(e, ctx.guild)
    await ctx.send(embed=e)

@automod.command(name="logs")
@owner_only()
async def am_logs(ctx, channel: discord.TextChannel = None):
    am = gconf(ctx.guild.id)["automod"]
    if channel:
        am["log_channel"] = channel.id; save()
        await ctx.send(embed=ok("AutoMod Log Channel Set", f"AutoMod logs → {channel.mention}"))
    else:
        am["log_channel"] = None; save()
        await ctx.send(embed=ok("AutoMod Log Channel Cleared","Using main log channel."))

# AutoMod toggle helper
def _am_toggle(flag):
    async def cmd(ctx, state: str):
        am = gconf(ctx.guild.id)["automod"]
        am[flag] = state.lower() in ("on","true","1","yes"); save()
        s = "🟢 enabled" if am[flag] else "🔴 disabled"
        await ctx.send(embed=ok("AutoMod Updated", f"`{flag}` → {s}"))
    return cmd

for _flag, _name in [
    ("block_invites","invites"),("block_roblox","roblox"),("block_links","links"),
    ("anti_swear","swear"),("anti_spam","spam"),("anti_mention","mentions"),
    ("anti_caps","caps"),("anti_emoji","emoji"),("anti_ghostping","ghostping")
]:
    _cmd = automod.command(name=_name)(owner_only()(_am_toggle(_flag)))

# AutoMod threshold commands
@automod.command(name="spamcount")
@owner_only()
async def am_spamcount(ctx, n: int):
    if n < 2: return await ctx.send(embed=bad("Invalid","Must be ≥ 2."))
    gconf(ctx.guild.id)["automod"]["spam_threshold"] = n; save()
    await ctx.send(embed=ok("Spam Threshold", f"Spam triggers after **{n} messages**."))

@automod.command(name="spamwindow")
@owner_only()
async def am_spamwindow(ctx, seconds: int):
    if seconds < 1: return await ctx.send(embed=bad("Invalid","Must be ≥ 1."))
    gconf(ctx.guild.id)["automod"]["spam_window"] = seconds; save()
    await ctx.send(embed=ok("Spam Window", f"Spam window set to **{seconds}s**."))

@automod.command(name="mentionlimit")
@owner_only()
async def am_mentionlimit(ctx, n: int):
    if n < 1: return await ctx.send(embed=bad("Invalid","Must be ≥ 1."))
    gconf(ctx.guild.id)["automod"]["mention_limit"] = n; save()
    await ctx.send(embed=ok("Mention Limit", f"Max **{n}** mentions per message."))

@automod.command(name="capspercent")
@owner_only()
async def am_capspercent(ctx, n: int):
    if not 10 <= n <= 100: return await ctx.send(embed=bad("Invalid","Must be 10–100."))
    gconf(ctx.guild.id)["automod"]["caps_percent"] = n; save()
    await ctx.send(embed=ok("Caps Percent", f"Caps spam triggers at **{n}%** capitals."))

@automod.command(name="emojilimit")
@owner_only()
async def am_emojilimit(ctx, n: int):
    if n < 1: return await ctx.send(embed=bad("Invalid","Must be ≥ 1."))
    gconf(ctx.guild.id)["automod"]["emoji_limit"] = n; save()
    await ctx.send(embed=ok("Emoji Limit", f"Max **{n}** emojis per message."))

# Custom word list
@automod.group(name="words", invoke_without_command=True)
@owner_only()
async def am_words(ctx):
    await ctx.send(embed=info("Custom Words",
        "`.automod words add <word>`\n"
        "`.automod words remove <word>`\n"
        "`.automod words list`", C_INFO))

@am_words.command(name="add")
async def words_add(ctx, *, word: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    am = gconf(ctx.guild.id)["automod"]
    w  = word.lower().strip()
    if w not in am["custom_words"]: am["custom_words"].append(w); save()
    await ctx.send(embed=ok("Word Added", f"Added `{w}` to the banned word list."))

@am_words.command(name="remove")
async def words_remove(ctx, *, word: str):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    am = gconf(ctx.guild.id)["automod"]
    w  = word.lower().strip()
    if w in am["custom_words"]: am["custom_words"].remove(w); save()
    await ctx.send(embed=ok("Word Removed", f"Removed `{w}` from banned word list."))

@am_words.command(name="list")
async def words_list(ctx):
    if ctx.author.id != ctx.guild.owner_id:
        return await ctx.send(embed=bad("Owner Only","Owner only."))
    am = gconf(ctx.guild.id)["automod"]
    cw = am.get("custom_words",[])
    await ctx.send(embed=info("📋  Custom Banned Words",
        ", ".join(f"`{w}`" for w in cw) if cw else "No custom words added.", C_INFO))

# ═══════════════════════════════════════════════════════════
#  SLASH COMMANDS  (mirrors prefix)
# ═══════════════════════════════════════════════════════════
an_sl = app_commands.Group(name="antinuke", description="Anti-nuke controls")

@an_sl.command(name="enable",  description="Enable anti-nuke")
@slash_owner()
async def sl_en(i): gconf(i.guild.id)["enabled"]=True; save(); await i.response.send_message(embed=ok("Enabled",f"🛡️ {i.guild.name} protected."),ephemeral=True)

@an_sl.command(name="disable", description="Disable anti-nuke")
@slash_owner()
async def sl_dis(i): gconf(i.guild.id)["enabled"]=False; save(); await i.response.send_message(embed=bad("Disabled","Anti-nuke off."),ephemeral=True)

@an_sl.command(name="status",  description="Show full status")
@slash_owner()
async def sl_status(i):
    g=gconf(i.guild.id); on=g["enabled"]
    e=discord.Embed(title="🛡️  Guardian Status",color=C_OK if on else C_BAD,timestamp=datetime.utcnow())
    e.add_field(name="Anti-Nuke",value="✅ ON" if on else "❌ OFF")
    e.add_field(name="AutoMod",value="✅ ON" if g["automod"].get("enabled") else "❌ OFF")
    e.add_field(name="Punishment",value=f"`{g['punishment']}`")
    e.add_field(name="Ping Guard",value=f"{len(g['protected_roles'])} role(s)")
    e.set_footer(text=FOOTER); _icon(e, i.guild)
    await i.response.send_message(embed=e,ephemeral=True)

@an_sl.command(name="stats", description="Statistics")
@slash_owner()
async def sl_stats(i):
    g=gconf(i.guild.id)
    e=info("📊 Stats",color=C_GOLD)
    e.add_field(name="Incidents",value=str(g["stats"]["incidents"]))
    e.add_field(name="Punished",value=str(g["stats"]["punished"]))
    e.add_field(name="Restored",value=str(g["stats"].get("restored",0)))
    _icon(e,i.guild); await i.response.send_message(embed=e,ephemeral=True)

bot.tree.add_command(an_sl)

# /whitelist
wl_sl = app_commands.Group(name="whitelist", description="Manage whitelist")
@wl_sl.command(name="add",description="Whitelist a user")
@app_commands.describe(member="User to whitelist")
@slash_owner()
async def sl_wl_add(i,member:discord.Member):
    g=gconf(i.guild.id)
    if member.id not in g["whitelist"]: g["whitelist"].append(member.id); save()
    await i.response.send_message(embed=ok("Whitelisted",f"{member.mention} added."),ephemeral=True)
@wl_sl.command(name="remove",description="Remove from whitelist")
@app_commands.describe(member="User to remove")
@slash_owner()
async def sl_wl_rm(i,member:discord.Member):
    g=gconf(i.guild.id)
    if member.id in g["whitelist"]: g["whitelist"].remove(member.id); save()
    await i.response.send_message(embed=ok("Removed",f"{member.mention} removed."),ephemeral=True)
@wl_sl.command(name="list",description="List whitelist")
@slash_owner()
async def sl_wl_ls(i):
    g=gconf(i.guild.id)
    await i.response.send_message(embed=info("Whitelist","\n".join(f"• <@{u}>" for u in g["whitelist"]) or "None.",C_INFO),ephemeral=True)
bot.tree.add_command(wl_sl)

# /pingguard
pg_sl=app_commands.Group(name="pingguard",description="Ping guard management")
@pg_sl.command(name="add",description="Protect a role from pings")
@app_commands.describe(role="Role to protect")
@slash_owner_wl()
async def sl_pg_add(i,role:discord.Role):
    g=gconf(i.guild.id)
    if role.id not in g["protected_roles"]: g["protected_roles"].append(role.id); save()
    await i.response.send_message(embed=ok("Protected",f"{role.mention} protected."),ephemeral=True)
@pg_sl.command(name="remove",description="Unprotect a role")
@app_commands.describe(role="Role to unprotect")
@slash_owner_wl()
async def sl_pg_rm(i,role:discord.Role):
    g=gconf(i.guild.id)
    if role.id in g["protected_roles"]: g["protected_roles"].remove(role.id); save()
    await i.response.send_message(embed=ok("Unprotected",f"{role.mention} unprotected."),ephemeral=True)
@pg_sl.command(name="list",description="List protected roles")
@slash_owner_wl()
async def sl_pg_ls(i):
    g=gconf(i.guild.id)
    roles=[i.guild.get_role(r) for r in g["protected_roles"] if i.guild.get_role(r)]
    await i.response.send_message(embed=info("📣 Protected Roles","\n".join(f"• {r.mention}" for r in roles) or "None.",C_WARN),ephemeral=True)
bot.tree.add_command(pg_sl)

# /automod group
am_sl=app_commands.Group(name="automod",description="AutoMod controls")
@am_sl.command(name="enable",description="Enable AutoMod")
@slash_owner()
async def sl_am_en(i): gconf(i.guild.id)["automod"]["enabled"]=True; save(); await i.response.send_message(embed=ok("AutoMod Enabled"),ephemeral=True)
@am_sl.command(name="disable",description="Disable AutoMod")
@slash_owner()
async def sl_am_dis(i): gconf(i.guild.id)["automod"]["enabled"]=False; save(); await i.response.send_message(embed=bad("AutoMod Disabled"),ephemeral=True)
@am_sl.command(name="status",description="Show AutoMod settings")
@slash_owner()
async def sl_am_st(i):
    am=gconf(i.guild.id)["automod"]
    e=discord.Embed(title="🤖 AutoMod Status",color=C_OK if am.get("enabled") else C_BAD,timestamp=datetime.utcnow())
    e.add_field(name="Status",value="✅ ON" if am.get("enabled") else "❌ OFF")
    e.add_field(name="Invites",value="🟢" if am.get("block_invites") else "🔴")
    e.add_field(name="Roblox",value="🟢" if am.get("block_roblox") else "🔴")
    e.add_field(name="Bad Words",value="🟢" if am.get("anti_swear") else "🔴")
    e.add_field(name="Spam",value="🟢" if am.get("anti_spam") else "🔴")
    e.add_field(name="Mentions",value="🟢" if am.get("anti_mention") else "🔴")
    e.add_field(name="Caps",value="🟢" if am.get("anti_caps") else "🔴")
    e.add_field(name="Emoji",value="🟢" if am.get("anti_emoji") else "🔴")
    e.add_field(name="Ghost Ping",value="🟢" if am.get("anti_ghostping") else "🔴")
    e.set_footer(text=FOOTER); _icon(e,i.guild)
    await i.response.send_message(embed=e,ephemeral=True)
bot.tree.add_command(am_sl)

# Other slash mirrors
@bot.tree.command(name="lockdown",description="Emergency lockdown")
@slash_owner()
async def sl_lock(i):
    await i.response.send_message(embed=warn("Locking…","Applying lockdown."),ephemeral=True)
    f=0
    for ch in i.guild.text_channels:
        try: await ch.set_permissions(i.guild.default_role,send_messages=False,reason="Lockdown")
        except Exception: f+=1
    t=len(i.guild.text_channels)
    e=discord.Embed(title="🔒 LOCKDOWN ACTIVE",description=f"**{t-f}/{t}** channels locked."+(f"\n⚠️ {f} failed." if f else ""),color=C_BAD,timestamp=datetime.utcnow())
    e.set_footer(text=FOOTER); _icon(e,i.guild); await i.edit_original_response(embed=e)

@bot.tree.command(name="unlock",description="Lift lockdown")
@slash_owner()
async def sl_unlock(i):
    await i.response.send_message(embed=warn("Unlocking…","Lifting lockdown."),ephemeral=True)
    for ch in i.guild.text_channels:
        try: await ch.set_permissions(i.guild.default_role,send_messages=None,reason="Unlock")
        except Exception: pass
    await i.edit_original_response(embed=ok("Lockdown Lifted","All channels unlocked."))

@bot.tree.command(name="maintenance",description="Pause or resume checks")
@app_commands.choices(state=[app_commands.Choice(name="on",value="on"),app_commands.Choice(name="off",value="off")])
@slash_owner()
async def sl_maint(i,state:app_commands.Choice[str]):
    on=state.value=="on"; gconf(i.guild.id)["maintenance"]=on; save()
    e=warn("Maintenance ON","All checks paused.") if on else ok("Maintenance OFF","Resumed.")
    _icon(e,i.guild); await i.response.send_message(embed=e,ephemeral=True)

@bot.tree.command(name="raidmode",description="Toggle raid mode")
@app_commands.choices(state=[app_commands.Choice(name="on",value="on"),app_commands.Choice(name="off",value="off")])
@slash_owner()
async def sl_raid(i,state:app_commands.Choice[str]):
    on=state.value=="on"; gconf(i.guild.id)["raid_mode"]=on; save()
    e=threat("Raid Mode ON","Server locked.") if on else ok("Raid Mode OFF","Unlocked.")
    _icon(e,i.guild); await i.response.send_message(embed=e,ephemeral=True)

@bot.tree.command(name="punishment",description="Set punishment mode")
@app_commands.choices(mode=[app_commands.Choice(name=m,value=m) for m in ["ban","kick","strip","quarantine"]])
@slash_owner()
async def sl_pun(i,mode:app_commands.Choice[str]):
    gconf(i.guild.id)["punishment"]=mode.value; save()
    await i.response.send_message(embed=ok(f"Punishment → {mode.value.capitalize()}"),ephemeral=True)

@bot.tree.command(name="unban",description="Unban a user by ID")
@app_commands.describe(user_id="Discord user ID")
@slash_owner()
async def sl_unban(i,user_id:str):
    try:
        u=await bot.fetch_user(int(user_id))
        await i.guild.unban(u,reason=f"Unbanned by {i.user}")
        await i.response.send_message(embed=ok("Unbanned",f"**{u}** unbanned."),ephemeral=True)
    except discord.NotFound: await i.response.send_message(embed=bad("Not Found",f"No banned user `{user_id}`."),ephemeral=True)
    except Exception as ex: await i.response.send_message(embed=bad("Error",str(ex)),ephemeral=True)

# ═══════════════════════════════════════════════════════════
if __name__ == "__main__":
    bot.run(TOKEN)

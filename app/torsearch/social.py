"""Social-media profile references (handles, channels, invites) in text or URLs.

Every pattern requires the platform's domain, so a bare "@name" is never guessed at,
except fediverse handles (@user@host), which carry their own domain.
"""
import re
from collections.abc import Callable

SOCIAL_KINDS = (
    "x", "instagram", "facebook", "tiktok", "reddit", "youtube", "discord",
    "github", "keybase", "whatsapp", "signal", "mastodon",
)

# Start of a host: not the tail of a longer domain name (fax.com is not x.com).
_AT = r"(?<![\w.-])"
_PRE = _AT + r"(?:(?:www|m|mobile|web)\.)?"
_HOST = r"((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})"

_X_RESERVED = frozenset(
    "about account compose download explore hashtag home i intent jobs login logout messages "
    "notifications privacy search settings share signup tos widgets".split()
)
_INSTAGRAM_RESERVED = frozenset("about accounts developer direct explore legal p reel reels stories tv".split())
_FACEBOOK_RESERVED = frozenset(
    "ads business dialog events friends gaming groups hashtag help home.php l.php login login.php "
    "marketplace messages notifications pages permalink.php photo.php plugins policies privacy profile.php "
    "reel reels search settings share share.php sharer sharer.php story.php watch".split()
)
_GITHUB_RESERVED = frozenset(
    "about account apps assets blog codespaces collections contact customer-stories dashboard "
    "downloads education enterprise events explore features home issues join login logout "
    "marketplace mobile new nonprofit notifications orgs organizations premium-support pricing "
    "pulls readme resources search security sessions settings signup site solutions sponsors "
    "stars team topics trending users watching why-github".split()
)
_KEYBASE_RESERVED = frozenset("_ blog docs download inv jobs team".split())
# Hosts that use /@name paths but are not fediverse servers.
_NOT_FEDIVERSE = (
    "instagram.com", "medium.com", "odysee.com", "rumble.com", "substack.com", "t.me", "telegram.me",
    "threads.com", "threads.net", "tiktok.com", "twitter.com", "x.com", "youtube.com",
)

Normalizer = Callable[[re.Match], str | None]


def _handle(reserved: frozenset[str] = frozenset(), *, prefix: str = "", lower: bool = True) -> Normalizer:
    def norm(m: re.Match) -> str | None:
        v = m.group(1).rstrip(".")
        if not v or v.lower() in reserved:
            return None
        return prefix + (v.lower() if lower else v)
    return norm


def _reddit(m: re.Match) -> str:
    return f"{'r' if m.group(1).lower() == 'r' else 'u'}/{m.group(2).lower()}"


def _fediverse_url(m: re.Match) -> str | None:
    host, user, remote = m.group(1).lower(), m.group(2), m.group(3)
    if any(host == d or host.endswith("." + d) for d in _NOT_FEDIVERSE):
        return None
    return f"{user}@{remote or host}".lower()


# (kind, needles, pattern, normalizer). A pattern only runs when one of its needles occurs
# in the lowercased text: the leading lookbehind defeats the regex engine's own literal
# search, so without the gate every pattern walks every character of every page.
_PLATFORMS: list[tuple[str, tuple[str, ...], re.Pattern, Normalizer]] = [
    (kind, needles, re.compile(pattern, re.IGNORECASE), norm) for kind, needles, pattern, norm in [
        ("x", ("x.com/", "twitter.com/"), _PRE + r"(?:twitter|x)\.com/@?([a-z0-9_]{1,15})(?![\w-])",
         _handle(_X_RESERVED)),
        ("instagram", ("instagram.com/",), _PRE + r"instagram\.com/([a-z0-9._]{1,30})(?!\w)",
         _handle(_INSTAGRAM_RESERVED)),
        ("facebook", ("facebook.com/", "fb.com/"), _PRE + r"(?:facebook|fb)\.com/([a-z0-9.]{5,50})(?![\w.])",
         _handle(_FACEBOOK_RESERVED)),
        ("facebook", ("profile.php",),
         _PRE + r"(?:facebook|fb)\.com/profile\.php\?(?:[^\s\"'<>#]*&)?id=(\d{5,20})(?!\d)", _handle()),
        ("tiktok", ("tiktok.com/",), _PRE + r"tiktok\.com/@([a-z0-9_.]{2,24})(?!\w)", _handle()),
        ("reddit", ("reddit.com/",),
         _AT + r"(?:(?:www|old|new|np|m)\.)?reddit\.com/(u|user|r)/([a-z0-9_-]{3,21})(?![\w-])", _reddit),
        ("youtube", ("youtube.com/",), _PRE + r"youtube\.com/(@[\w.-]{3,30}|(?:c|user)/[\w-]{1,100})(?![\w.-])",
         _handle()),
        ("youtube", ("youtube.com/channel/",), _PRE + r"youtube\.com/channel/(UC[\w-]{22})(?![\w-])",
         _handle(prefix="channel/", lower=False)),
        ("discord", ("discord.gg/", "/invite/"),
         _AT + r"(?:discord\.gg|(?:www\.)?discord(?:app)?\.com/invite)/([a-z0-9-]{2,32})(?![\w-])",
         _handle(lower=False)),
        ("github", ("github.com/",), _AT + r"(?:www\.)?github\.com/([a-z0-9][a-z0-9-]{0,38})(?![\w-])",
         _handle(_GITHUB_RESERVED)),
        ("keybase", ("keybase.io/",), _AT + r"(?:www\.)?keybase\.io/([a-z0-9_]{2,16})(?![\w-])",
         _handle(_KEYBASE_RESERVED)),
        ("whatsapp", ("wa.me/",), _AT + r"wa\.me/\+?(\d{7,15})(?!\d)", _handle(prefix="+")),
        ("whatsapp", ("api.whatsapp.com/",),
         _AT + r"api\.whatsapp\.com/send/?\?(?:[^\s\"'<>#]*&)?phone=\+?(\d{7,15})(?!\d)", _handle(prefix="+")),
        ("whatsapp", ("chat.whatsapp.com/",), _AT + r"chat\.whatsapp\.com/(?:invite/)?([a-z0-9]{6,32})(?![\w-])",
         _handle(prefix="invite/", lower=False)),
        ("signal", ("signal.me/",), _AT + r"signal\.me/#(p/\+\d{7,15}|eu/[\w-]{8,200})", _handle(lower=False)),
        ("signal", ("signal.group/",), _AT + r"signal\.group/#([\w-]{8,200})", _handle(prefix="group/", lower=False)),
        ("mastodon", ("@",), r"(?<![\w@/.+-])@([a-z0-9_]{1,30})@" + _HOST + r"(?![\w-])",
         lambda m: f"{m.group(1)}@{m.group(2)}".lower()),
        ("mastodon", ("/@",), r"https?://" + _HOST + r"/@([a-z0-9_]{1,30})(?:@" + _HOST + r")?(?![\w.@-])",
         _fediverse_url),
    ]
]


def extract_social(text: str) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    lowered = text.lower()
    for kind, needles, regex, norm in _PLATFORMS:
        if not any(n in lowered for n in needles):
            continue
        for m in regex.finditer(text):
            if value := norm(m):
                found.add((kind, value))
    return found


def _split(value: str) -> tuple[str, str]:
    head, _, tail = value.partition("/")
    return head, tail


_PROFILE: dict[str, Callable[[str], str]] = {
    "telegram": lambda v: f"https://t.me/{v}",
    "x": lambda v: f"https://x.com/{v}",
    "instagram": lambda v: f"https://www.instagram.com/{v}/",
    "facebook": lambda v: f"https://www.facebook.com/profile.php?id={v}" if v.isdigit() else f"https://www.facebook.com/{v}",
    "tiktok": lambda v: f"https://www.tiktok.com/@{v}",
    "reddit": lambda v: f"https://www.reddit.com/{v}",
    "youtube": lambda v: f"https://www.youtube.com/{v}",
    "discord": lambda v: f"https://discord.gg/{v}",
    "github": lambda v: f"https://github.com/{v}",
    "keybase": lambda v: f"https://keybase.io/{v}",
    "whatsapp": lambda v: (f"https://chat.whatsapp.com/{_split(v)[1]}" if v.startswith("invite/")
                           else f"https://wa.me/{v.lstrip('+')}"),
    "signal": lambda v: (f"https://signal.group/#{_split(v)[1]}" if v.startswith("group/")
                         else f"https://signal.me/#{v}"),
    "mastodon": lambda v: "https://{1}/@{0}".format(*v.split("@", 1)),
}


def profile_url(kind: str, value: str) -> str | None:
    build = _PROFILE.get(kind)
    return build(value) if build else None

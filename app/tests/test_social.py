from torsearch.social import SOCIAL_KINDS, extract_social, profile_url


def kinds(text: str, kind: str) -> set[str]:
    return {v for k, v in extract_social(text) if k == kind}


def test_x_merges_twitter_and_skips_share_buttons():
    text = """
    https://x.com/DarkOps https://twitter.com/@Leaker_01/status/123 www.twitter.com/mirror
    https://twitter.com/intent/tweet?text=hi https://x.com/share?url=a https://x.com/i/web/status/1
    https://twitter.com/home fax.com/foo https://x.com/toolonghandle_1234
    """
    assert kinds(text, "x") == {"darkops", "leaker_01", "mirror"}


def test_instagram_facebook_tiktok():
    text = """
    instagram.com/some.user_ https://www.instagram.com/p/Cxyz/ instagram.com/explore/tags/a
    https://facebook.com/ShopPage https://m.facebook.com/profile.php?id=100012345678
    https://www.facebook.com/sharer/sharer.php?u=x fb.com/plugins/like facebook.com/sharer.php?u=y
    https://www.tiktok.com/@Seller.one/video/1 tiktok.com/discover
    """
    assert kinds(text, "instagram") == {"some.user_"}
    assert kinds(text, "facebook") == {"shoppage", "100012345678"}
    assert kinds(text, "tiktok") == {"seller.one"}


def test_reddit_youtube_discord_case_rules():
    text = """
    https://old.reddit.com/user/Throwaway_9 reddit.com/r/DarkNetMarkets/comments/x reddit.com/submit?url=a
    youtube.com/@ChanName youtube.com/channel/UCabcdefghijklmnopqrstuV youtube.com/watch?v=1
    https://discord.gg/AbCdEf https://discord.com/invite/XyZ123
    """
    assert kinds(text, "reddit") == {"u/throwaway_9", "r/darknetmarkets"}
    assert kinds(text, "youtube") == {"@channame", "channel/UCabcdefghijklmnopqrstuV"}
    assert kinds(text, "discord") == {"AbCdEf", "XyZ123"}


def test_github_keybase():
    text = "github.com/Evil-Org/tool github.com/login github.com/features keybase.io/Alice keybase.io/docs"
    assert kinds(text, "github") == {"evil-org"}
    assert kinds(text, "keybase") == {"alice"}


def test_whatsapp_signal_mastodon():
    text = """
    https://wa.me/15551234567 https://api.whatsapp.com/send?phone=447700900123 chat.whatsapp.com/GrpCode1
    https://signal.me/#p/+15551234567 signal.group/#CjQKIabc
    follow @Alice@Mastodon.Social or https://infosec.exchange/@bob
    medium.com/@writer tiktok.com/@dancer https://t.me/@somebot https://odysee.com/@channel:1
    """
    assert kinds(text, "whatsapp") == {"+15551234567", "+447700900123", "invite/GrpCode1"}
    assert kinds(text, "signal") == {"p/+15551234567", "group/CjQKIabc"}
    assert kinds(text, "mastodon") == {"alice@mastodon.social", "bob@infosec.exchange"}


def test_profile_url():
    assert profile_url("x", "darkops") == "https://x.com/darkops"
    assert profile_url("reddit", "r/darknetmarkets") == "https://www.reddit.com/r/darknetmarkets"
    assert profile_url("mastodon", "bob@infosec.exchange") == "https://infosec.exchange/@bob"
    assert profile_url("whatsapp", "+15551234567") == "https://wa.me/15551234567"
    assert profile_url("btc", "1abc") is None
    assert set(SOCIAL_KINDS) >= {"x", "github", "mastodon"}

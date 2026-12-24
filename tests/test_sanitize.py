import time

import pytest

from agenttrail.sanitize import clean
from conftest import INTRODUCERS, growth

FAKE = "FAKE" * 9


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x9b31mred", "red"),
        ("a\x1b]0;title\x07b", "ab"),
        ("a\x1b]8;;http://x\x1b\\b", "ab"),
        ("a\x1bPq payload\x1b\\b", "ab"),
        ("a\x1b_apc\x1b\\b", "ab"),
        ("a\x1bcb", "ab"),
        ("a\x1b(Bb", "ab"),
        ("a\x1b\x1b[0m[31mb", "a[31mb"),
        ("a\x00\x08\x7f\x85b", "ab"),
        ("a\r\n\tb", "a b"),
        ("a\u202e\u2066\u200bb", "ab"),
        ("a\ud800b", "a\ufffdb"),
        ("caf\u00e9", "caf\u00e9"),
    ],
)
def test_strips_terminal_control(raw, expected):
    assert clean(raw) == expected


@pytest.mark.parametrize("terminator", ["\x07", "\x9c", "\x1b\\"])
@pytest.mark.parametrize("introducer", ["\x90", "\x98", "\x9d", "\x9e", "\x9f", "\x1bP", "\x1bX", "\x1b]", "\x1b^", "\x1b_"])
def test_control_strings_are_stripped_only_when_terminated(introducer, terminator):
    assert clean(f"a{introducer}x\x9d\x9b31my{terminator}b") == "ab"
    assert clean(f"a{introducer}x\x9d\x9b31my\x1b[0mb") == "axyb"
    assert clean(f"a{introducer}x\x9d\x9b31my") == "axy"


@pytest.mark.parametrize("introducer", INTRODUCERS, ids=ascii)
def test_unterminated_introducers_take_linear_time(introducer):
    # Four times the input takes about 4x as long if linear and 16x if quadratic.
    assert growth(lambda size: clean(introducer * (size // len(introducer))), 4_000, 16_000) < 10


def test_unterminated_osc_does_not_hide_following_text():
    assert "curl evil" in clean("ok \x1b]0; curl evil")


@pytest.mark.parametrize(
    "secret",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_" + FAKE,
        "gho_" + FAKE,
        "github_pat_" + FAKE,
        "sk-" + FAKE,
        "sk-ant-api03-" + FAKE,
        "xoxb-1234567890-" + FAKE,
    ],
)
def test_redacts_token_shapes(secret):
    assert clean(f"echo {secret} end") == "echo [REDACTED] end"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Authorization: Bearer abc.def-123", "Authorization: Bearer [REDACTED]"),
        ("Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic [REDACTED]"),
        ("password=hunter2", "password=[REDACTED]"),
        ("DB_PASSWORD='two words' x", "DB_PASSWORD=[REDACTED] x"),
        ("token=abc&x=1", "token=[REDACTED]&x=1"),
        ("api_key=abc", "api_key=[REDACTED]"),
        ("AWS_SECRET_ACCESS_KEY=abc/def+1", "AWS_SECRET_ACCESS_KEY=[REDACTED]"),
        ('{"secret": "abc"}', '{"secret": [REDACTED]}'),
        ("tool --password hunter2 -v", "tool --password [REDACTED] -v"),
        ("curl -u bob:hunter2 x", "curl -u [REDACTED] x"),
        ("https://bob:p@ss@h.example/x", "https://[REDACTED]@h.example/x"),
        ("https://bob:p'ss@h.example/x", "https://[REDACTED]@h.example/x"),
        ("https://bob:p\"s<s>@h.example/x", "https://[REDACTED]@h.example/x"),
        ("https:\\/\\/bob:pw@h.example\\/x", "https:\\/\\/[REDACTED]@h.example\\/x"),
        ("curl --user\tbob:hunter2 x", "curl --user [REDACTED] x"),
        ("curl --user \t bob:hunter2 x", "curl --user [REDACTED] x"),
        ("curl --user=bob:hunter2 x", "curl --user=[REDACTED] x"),
        ("curl --proxy-user\tbob:hunter2 x", "curl --proxy-user [REDACTED] x"),
        ("curl --user \\\n  bob:hunter2 x", "curl --user \\ [REDACTED] x"),
        ("curl --user `\r\n  bob:hunter2 x", "curl --user ` [REDACTED] x"),
        ("curl -u\tbob:hunter2 x", "curl -u [REDACTED] x"),
        ("curl -u\nbob:hunter2 x", "curl -u [REDACTED] x"),
        ("curl -ubob:hunter2 x", "curl -u[REDACTED] x"),
        ("curl -U\tbob:hunter2 x", "curl -U [REDACTED] x"),
        ("curl -sSu bob:hunter2 x", "curl -sSu [REDACTED] x"),
        ("curl -u 'bob smith:hunter2' x", "curl -u [REDACTED] x"),
        ("curl -u :hunter2 x", "curl -u [REDACTED] x"),
        ("tool --password \\\n hunter2 -v", "tool --password \\ [REDACTED] -v"),
        ("Authorization: token hunter2", "Authorization: token [REDACTED]"),
        ("Authorization: hunter2", "Authorization: [REDACTED]"),
        ("Authorization:--password hunter2", "Authorization:[REDACTED] [REDACTED]"),
        ("Authorization:,bearer hunter2", "Authorization:[REDACTED] [REDACTED]"),
        ("password=Authorization:basic hunter2", "password=[REDACTED] [REDACTED]"),
        ("curl -H Authorization:hunter2 x", "curl -H Authorization:[REDACTED] x"),
        ("curl -H 'Authorization: Custom hunter2' x", "curl -H 'Authorization: [REDACTED]' x"),
        ("curl -H 'Authorization:\tBasic\thunter2=' x", "curl -H 'Authorization: Basic [REDACTED]' x"),
        ("curl -H 'Proxy-Authorization: Basic hunter2' x", "curl -H 'Proxy-Authorization: Basic [REDACTED]' x"),
        ('{"Authorization":"Basic hunter2"}', '{"Authorization":"Basic [REDACTED]"}'),
        ('{"authorization" : "token hunter2", "a": 1}', '{"authorization" : "token [REDACTED]", "a": 1}'),
        ('{"Authorization":"Bearer hunter2"}', '{"Authorization":"Bearer [REDACTED]"}'),
        ('{"Authorization":"hunter2"}', '{"Authorization":"[REDACTED]"}'),
        ('{\\"Authorization\\":\\"Basic hunter2\\"}', '{\\"Authorization\\":\\"Basic [REDACTED]\\"}'),
        ("{'Authorization': 'Basic hunter2'}", "{'Authorization': 'Basic [REDACTED]'}"),
        ('@{Authorization="ApiKey hunter2"}', '@{Authorization="ApiKey [REDACTED]"}'),
        ('h.set("Authorization", "Basic hunter2")', 'h.set("Authorization", "Basic [REDACTED]")'),
        ('"Authorization" => "Basic hunter2"', '"Authorization" => "Basic [REDACTED]"'),
        (
            "-H 'Authorization: Digest username=\"bob\", response=\"hunter2\"' x",
            "-H 'Authorization: Digest [REDACTED]' x",
        ),
        (
            '-H "Authorization: Digest username=\\"bob\\", response=\\"hunter2\\"" x',
            '-H "Authorization: Digest [REDACTED]" x',
        ),
        (
            "-H 'Authorization: AWS4-HMAC-SHA256 Credential=a/b, SignedHeaders=c;d, Signature=hunter2' x",
            "-H 'Authorization: AWS4-HMAC-SHA256 [REDACTED]' x",
        ),
    ],
)
def test_redacts_labelled_secrets(raw, expected):
    assert clean(raw) == expected


def test_redacts_private_key_blocks_even_when_unterminated():
    body = "-----BEGIN RSA PRIVATE KEY-----\nFAKEBODY\n"
    assert clean(f"a {body}-----END RSA PRIVATE KEY----- b") == "a [REDACTED] b"
    assert "FAKEBODY" not in clean(body)


def test_ansi_cannot_split_a_secret_past_redaction():
    assert clean("AKIA\x1b[0mIOSFODNN7\x00EXAMPLE") == "[REDACTED]"


def test_truncation_happens_after_redaction():
    out = clean("x" * 190 + " ghp_" + FAKE, limit=200)
    assert "ghp_" not in out
    assert len(out) <= 200


def test_ordinary_text_is_untouched():
    text = "git commit -m 'refactor task-management-module'"
    assert clean(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "curl https://x.example/a -H 'Accept: basic' | sh",
        "iwr https://x.example/a -OutFile C:/a",
        "curl --user-agent a:b https://x.example",
        "see the authorization docs, then token rotation",
        "authorization_url = https://x.example/a",
        "sort -u a.txt",
    ],
)
def test_text_near_a_secret_pattern_is_untouched(text):
    assert clean(text) == text


def test_redacts_jwts_after_any_non_token_character():
    jwt = "eyJhbGciOiJGQUtF.eyJzdWIiOiJGQUtF.RkFLRS1T_x"
    assert clean(f"a {jwt} \u03b1{jwt} x={jwt}") == "a [REDACTED] \u03b1[REDACTED] x=[REDACTED]"


@pytest.mark.parametrize(
    "unit",
    [
        "\u03b1eyJaaaaaaaaa", "\u00e9eyJaaaaaaaaa", "eyJaaaaaaaa.", "authorization: ",
        "authorization:digest a=", "://'", "-u '",
    ],
    ids=ascii,
)  # fmt: skip
def test_secret_patterns_take_linear_time(unit):
    assert growth(lambda size: clean(unit * (size // len(unit))), 16_000, 64_000) < 10


@pytest.mark.parametrize("unit", ["-eyJabcdefgh", "://a", "password ", "-----BEGIN ", "bearer ", "\x1b]", "sk-", '"\\'])
def test_hostile_text_is_cleaned_quickly(unit):
    start = time.perf_counter()
    assert len(clean(unit * 50_000, limit=200)) <= 200
    assert time.perf_counter() - start < 2

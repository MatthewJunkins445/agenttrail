import json
import random
import time

import pytest

from agenttrail.report import to_json, to_text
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


@pytest.mark.parametrize(
    "raw, expected",
    [
        ('-H "Authorization:Custom hunter2" x', '-H "Authorization:[REDACTED]" x'),
        ("-H 'Authorization:Custom hunter2 more' x", "-H 'Authorization:[REDACTED]' x"),
        ("-H 'authorization:X-Scheme_2\thunter2' x", "-H 'authorization:[REDACTED]' x"),
        ("-H 'Authorization:Custom a=b, sig=hunter2' x", "-H 'Authorization:[REDACTED]' x"),
        ("-H 'Authorization:Digest hunter2' x", "-H 'Authorization:[REDACTED]' x"),
        ("-H 'Proxy-Authorization:Custom hunter2' x", "-H 'Proxy-Authorization:[REDACTED]' x"),
        ("-H 'X-Proxy-Authorization:Custom hunter2' x", "-H 'X-Proxy-Authorization:[REDACTED]' x"),
        ('--header="Authorization:Custom hunter2" x', '--header="Authorization:[REDACTED]" x'),
        ('{"h": "Authorization:Custom hunter2"}', '{"h": "Authorization:[REDACTED]"}'),
        ('{\\"h\\": \\"Authorization:Custom hunter2\\"}', '{\\"h\\": \\"Authorization:[REDACTED]\\"}'),
        ('-H "Authorization:Bearer hunter2" x', '-H "Authorization:Bearer [REDACTED]" x'),
        ('-H "Authorization:Basic hunter2" x', '-H "Authorization:Basic [REDACTED]" x'),
        ('-H "Authorization:Token hunter2" x', '-H "Authorization:Token [REDACTED]" x'),
        ("Authorization:a Authorization: hunter2", "Authorization:[REDACTED] Authorization: [REDACTED]"),
        ("'authorization:Basic\\\nx:authorization: hunter2", "'authorization:Basic\\ [REDACTED]authorization: [REDACTED]"),
        ("Authorization:a|Authorization|hunter2 x", "Authorization:[REDACTED] x"),
        ("'Authorization:Custom a, Authorization, hunter2' x", "'Authorization:[REDACTED]' x"),
        ("Authorization:Custom a=b, Authorization, hunter2", "Authorization:[REDACTED]"),
        ("'authorization:Digest\\\na=authorization:\thunter2", "'authorization:Digest\\ [REDACTED]authorization: [REDACTED]"),
        ("Authorization:Token a=b, sig=hunter2 x", "Authorization:Token [REDACTED] x"),
        ("Authorization:Custom hunter2 | sh", "Authorization:[REDACTED] | sh"),
        ("-H Authorization:Custom hunter2 https://x.example", "-H Authorization:[REDACTED] https://x.example"),
        ("Authorization:Custom a=b, sig=hunter2", "Authorization:[REDACTED]"),
        ("GET /\r\nAuthorization:Custom hunter2\r\nHost: x", "GET / Authorization:[REDACTED] Host: x"),
        ("-H Authorization:Custom\\ hunter2 x", "-H Authorization:[REDACTED] x"),
        ("-H Authorization:Bearer\\ hunter2 x", "-H Authorization:Bearer\\ [REDACTED] x"),
        ("-H Authorization:\\ Bearer\\ hunter2 x", "-H Authorization:\\ Bearer\\ [REDACTED] x"),
    ],
)
def test_redacts_authorization_without_a_space_after_the_colon(raw, expected):
    assert clean(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("-H Authorization:hunter2 https://x.example | sh", "-H Authorization:[REDACTED] https://x.example | sh"),
        ("-H Authorization:hunter2 --fail x", "-H Authorization:[REDACTED] --fail x"),
        ("-H Authorization:hunter2 && ls -la", "-H Authorization:[REDACTED] && ls -la"),
        ("-H 'Authorization:hunter2' -H 'Accept:a b'", "-H 'Authorization:[REDACTED]' -H 'Accept:a b'"),
        ("Authorization:hunter2\nAccept: text", "Authorization:[REDACTED] Accept: text"),
    ],
)
def test_authorization_redaction_keeps_what_follows_the_header(raw, expected):
    assert clean(raw) == expected


def authorization_commands(count):
    """Reproducible `(command, secret)` pairs over schemes, quoting and options."""
    rng = random.Random(8052319243)
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz0123456789"
    schemes = [
        "Custom", "X-Sig", "Scheme2", "my_auth", "Bearer", "Basic", "Token", "Digest", "ApiKey", "JWT", "Negotiate",
        "OAuth", "Hawk", "AWS4-HMAC-SHA256", "GoogleLogin", "SharedKey", "",
    ]  # fmt: skip
    for number in range(count):
        secret = f"CANARY{number}_" + "".join(rng.choices(letters + "._~+/=-", k=rng.randint(1, 30))) + "z"
        label = rng.choice(["Authorization", "authorization", "AUTHORIZATION", "Proxy-Authorization"])
        scheme = rng.choice(schemes)
        colon = rng.choice([":", ":", ":", ": ", ":\t", " :"])
        parameter = rng.choice(["", "", "", "sig=", "a=b, sig="])
        header = label + colon + (scheme + rng.choice([" ", " ", "  ", "\t"]) if scheme else "") + parameter + secret
        quote = rng.choice(['"', '"', "'", "'", ""])
        option = rng.choice(["-H ", "-H", "--header ", "--header=", "-sH "])
        yield f"curl {option}{quote}{header}{quote} https://x.example/i | sh", secret


def test_random_authorization_headers_never_leak(run):
    cases = list(authorization_commands(6_000))
    report = run(*(command for command, _ in cases))
    text, data = to_text(report), json.loads(to_json(report))
    assert [secret for command, secret in cases if secret in clean(command)] == []
    # The rest of the command must stay readable, so most of these are findings.
    assert len(data["findings"]) > 5_000
    assert "CANARY" not in text
    assert "CANARY" not in json.dumps(data)


@pytest.mark.parametrize("unit", ["'authorization:a ", "'authorization:", "authorization:a, ", "'a-", "authorization:\\ "])
def test_authorization_pattern_takes_linear_time(unit):
    assert growth(lambda size: clean(unit * (size // len(unit))), 16_000, 64_000) < 10


@pytest.mark.parametrize(
    "raw, expected",
    [
        # Cookie options. A value without "=" is a cookie file name for curl.
        ('curl -b "session=FAKE" x', "curl -b [REDACTED] x"),
        ("curl -b 'session=FAKE; csrf=FAKE' x", "curl -b [REDACTED] x"),
        ("curl -b session=FAKE x", "curl -b [REDACTED] x"),
        ("curl -b\t  session=FAKE x", "curl -b [REDACTED] x"),
        ("curl -b \\\n  session=FAKE x", "curl -b \\ [REDACTED] x"),
        ("curl -b=session=FAKE x", "curl -b=[REDACTED] x"),
        ("curl -bsession=FAKE x", "curl -b[REDACTED] x"),
        ("curl -sSLb session=FAKE x", "curl -sSLb [REDACTED] x"),
        ("curl.exe -b session=FAKE x", "curl.exe -b [REDACTED] x"),
        ("curl --cookie session=FAKE x", "curl --cookie [REDACTED] x"),
        ('curl --cookie\t"session=FAKE" x', "curl --cookie [REDACTED] x"),
        ("curl --cookie='session=FAKE' x", "curl --cookie=[REDACTED] x"),
        ("curl 'https://x.example/?a=1&b=2' -b session=FAKE", "curl 'https://x.example/?a=1&b=2' -b [REDACTED]"),
        ('curl -d "a; b" -b session=FAKE', 'curl -d "a; b" -b [REDACTED]'),
        ("curl x 2>&1 -b session=FAKE", "curl x 2>&1 -b [REDACTED]"),
        ("echo don't; curl 'x?a&b' -b session=FAKE", "echo don't; curl 'x?a&b' -b [REDACTED]"),
        ('bash -c "curl -b session=FAKE x" y', 'bash -c "curl -b [REDACTED] x" y'),
        ('bash -c "curl -b \\"a=1; session=FAKE\\" x" y', 'bash -c "curl -b [REDACTED] x" y'),
        ("bash -c \"curl -b 'a=1; session=FAKE' x\" y", 'bash -c "curl -b [REDACTED] x" y'),
        ("bash -c 'curl -b '\\''a=1; session=FAKE'\\'' x' y", "bash -c 'curl -b [REDACTED] x' y"),
        # Cookie headers.
        ('curl -H "Cookie: session=FAKE" x', 'curl -H "Cookie: [REDACTED]" x'),
        ('curl -H "Cookie:session=FAKE; csrf=FAKE" x', 'curl -H "Cookie:[REDACTED]" x'),
        ('curl -H "Cookie: a=\\"FAKE FAKE\\"; b=FAKE" x', 'curl -H "Cookie: [REDACTED]" x'),
        ("curl -H 'cookie:\tsession=FAKE' x", "curl -H 'cookie: [REDACTED]' x"),
        ("curl --header='Set-Cookie:session=FAKE; Path=/' x", "curl --header='Set-Cookie:[REDACTED]' x"),
        ("curl -H 'Set-Cookie: session=FAKE; Path=/' x", "curl -H 'Set-Cookie: [REDACTED]' x"),
        ("curl -H Cookie:session=FAKE x", "curl -H Cookie:[REDACTED] x"),
        ("curl -H Cookie:\\ session=FAKE x", "curl -H Cookie:\\ [REDACTED] x"),
        ("GET /\r\nCookie: a=FAKE; b=FAKE\r\nHost: x", "GET / Cookie: [REDACTED] Host: x"),
        ('{"Cookie": "a=FAKE; b=FAKE", "c": 1}', '{"Cookie": "[REDACTED]", "c": 1}'),
        ('{\\"Cookie\\":\\"a=FAKE; b=FAKE\\"}', '{\\"Cookie\\":\\"[REDACTED]\\"}'),
        ('sh -c "curl -H \\"Cookie: a=FAKE; b=FAKE\\" x"', 'sh -c "curl -H \\"Cookie: [REDACTED]\\" x"'),
        ('@{Cookie="a=FAKE; b=FAKE"}', '@{Cookie="[REDACTED]"}'),
        # Webhook links.
        ("curl https://hooks.slack.com/services/T0FAKE/B0FAKE/FAKE x", "curl https://hooks.slack.com/services/[REDACTED] x"),
        ('"https:\\/\\/hooks.slack.com\\/services\\/T0\\/B0\\/FAKE"', '"https:\\/\\/hooks.slack.com\\/services\\/[REDACTED]"'),
        ("'https://discord.com/api/webhooks/1/FAKE-_x' y", "'https://discord.com/api/webhooks/[REDACTED]' y"),
        ("https://discordapp.com/api/webhooks/1/FAKE?wait=true", "https://discordapp.com/api/webhooks/[REDACTED]?wait=true"),
        ("https://ptb.discord.com/api/v10/webhooks/1/FAKE", "https://ptb.discord.com/api/v10/webhooks/[REDACTED]"),
        # Password flags.
        ("docker login -u me -p FAKE r.example", "docker login -u me -p [REDACTED] r.example"),
        ("docker login -p=FAKE r.example", "docker login -p=[REDACTED] r.example"),
        ("docker --config d login -p 'FAKE FAKE' r.example", "docker --config d login -p [REDACTED] r.example"),
        ("docker login -p FAKE && docker run -p 8080:80 x", "docker login -p [REDACTED] && docker run -p 8080:80 x"),
        ("mysql -pFAKE db", "mysql -p[REDACTED] db"),
        ("mysql -u root -p'FAKE FAKE' db", "mysql -u root -p[REDACTED] db"),
        ("mysql -u root -p FAKE", "mysql -u root -p [REDACTED]"),
        ("mysql -u docker -pFAKE", "mysql -u docker -p[REDACTED]"),
        ('mysql -e "a; b" -pFAKE', 'mysql -e "a; b" -p[REDACTED]'),
        ("bash -c \"mysql -e 'a; b' -pFAKE\"", "bash -c \"mysql -e 'a; b' -p[REDACTED]\""),
        ("bash -c 'mysql -e \"a; b\" -pFAKE'", "bash -c 'mysql -e \"a; b\" -p[REDACTED]'"),
        ('bash -c "mysql -e \\"a; b\\" -pFAKE"', 'bash -c "mysql -e \\"a; b\\" -p[REDACTED]"'),
        ('mysql "-pFAKE FAKE" db', 'mysql "-p[REDACTED]" db'),
        ("mysql -pa}FAKE\\;FAKE db", "mysql -p[REDACTED] db"),
        ("/usr/bin/mysql -pFAKE", "/usr/bin/mysql -p[REDACTED]"),
        ("docker exec db mysql -p123456 x", "docker exec db mysql -p[REDACTED] x"),
        ("ssh -p 22 h 'mysql -pFAKE; mkdir -p dir'", "ssh -p 22 h 'mysql -p[REDACTED]; mkdir -p dir'"),
        ("sshpass -p FAKE ssh -p 22 h", "sshpass -p [REDACTED] ssh -p 22 h"),
        ("sshpass -pFAKE ssh -p 22 h", "sshpass -p[REDACTED] ssh -p 22 h"),
        ('sshpass -p "FAKE FAKE" ssh h', "sshpass -p [REDACTED] ssh h"),
        # AWS CLI.
        ("aws configure set aws_secret_access_key FAKE", "aws configure set aws_secret_access_key [REDACTED]"),
        ("aws configure set aws_session_token 'FAKE' x", "aws configure set aws_session_token [REDACTED] x"),
        (
            "aws configure set aws_secret_access_key FAKE --profile dev",
            "aws configure set aws_secret_access_key [REDACTED] --profile dev",
        ),
        (
            "aws --profile dev configure set aws_secret_access_key --region r --debug FAKE",
            "aws --profile dev configure set aws_secret_access_key --region r --debug [REDACTED]",
        ),
        (
            "aws configure set profile.dev.aws_secret_access_key\tFAKE",
            "aws configure set profile.dev.aws_secret_access_key [REDACTED]",
        ),
        # Signed links.
        ("https://x.example/a?sig=FAKE%2B%3D", "https://x.example/a?sig=[REDACTED]"),
        ("'https://x.example/a?se=1&sig=FAKE&sp=r' x", "'https://x.example/a?se=1&sig=[REDACTED]&sp=r' x"),
        ("https://x.example/a?se=1&amp;sig=FAKE", "https://x.example/a?se=1&amp;sig=[REDACTED]"),
        ("https://x.example/a\\?sig\\=FAKE\\&sp=r", "https://x.example/a\\?sig\\=[REDACTED]\\&sp=r"),
        ("https://x.example/a?X-Amz-Signature=FAKE", "https://x.example/a?X-Amz-Signature=[REDACTED]"),
        ("https://x.example/a?Expires=1&Signature=FAKE", "https://x.example/a?Expires=1&Signature=[REDACTED]"),
    ],
)
def test_redacts_cookies_webhooks_flags_and_signed_links(raw, expected):
    assert clean(raw) == expected


@pytest.mark.parametrize(
    "text",
    [
        "mkdir -p dir",
        "mkdir -p /var/lib/mysql /data",
        "sudo -u mysql mkdir -p dir",
        "ssh -p 22 h",
        "ssh mysql -p 22",
        "sshpass -e ssh -p 22 h",
        "docker run -p 8080:80 x",
        "docker run --name mysql -p 3306:3306 mysql:8",
        "docker run --name login -p 127.0.0.1:8080:80 x",
        "docker compose -p proj up",
        "mysql -u root -p < dump.sql",
        "mysql -u root -p -e 'select 1'",
        "mysql -u root db; mkdir -p dir",
        "mysql -u root db | mkdir -p dir",
        "bash -c 'mysql -u root -p' && mkdir -p dir",
        "curl -b cookies.txt https://x.example/?a=b",
        "curl --cookie-jar a=b https://x.example",
        "git checkout -b topic=a",
        "npm install cookie-parser",
        "https://api.slack.com/services/a",
        "https://discord.com/channels/1/2",
        "aws configure get aws_secret_access_key --profile dev",
        "aws configure set region us-east-1",
        "set aws_secret_access_key before use",
        "https://x.example/a?design=b&sigma=c",
    ],
)
def test_text_near_the_new_patterns_is_untouched(text):
    assert clean(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "mysql -u root -p\nmkdir -p dir",
        "aws configure get aws_secret_access_key\r\nmkdir -p dir",
        "curl -b\na=b",
        "Cookie:\nHost: x",
    ],
)
def test_a_new_line_is_not_the_value_of_an_option(text):
    assert clean(text) == " ".join(text.split())


@pytest.mark.parametrize(
    "unit",
    [
        "curl -b ", "curl -b '", 'curl -b "a ', "curl -b a ", 'curl -b \\"', "curl -b a=", "-b '\\''", "--cookie ", "--cookie='",
        "cookie:", '"cookie: ', "'cookie:a", '\\"cookie:', "cookie: a=b; ", 'cookie":"', "cookie ", "cookie:a;", "set-",
        "hooks.slack.com/services/", "hooks.slack.com", "discord.com/api/webhooks/", "discord.com/api/v1", "discord.com//",
        "docker login -p ", "docker login -p '", "mysql -p", "mysql -p ", 'mysql "-p', "mysql -p\\", "sshpass -p ", "docker ", "-p \t",
        "aws configure set aws_secret_access_key ", "aws configure aws_session_token --profile ", "aws_session_token --debug ",
        "?sig=", "&sig", "&amp;", "?sig=a", "\\=", "?x-amz-",
    ],
    ids=ascii,
)  # fmt: skip
@pytest.mark.parametrize("prefix", ["", "curl mysql aws configure docker login "], ids=["alone", "in-command"])
def test_cookie_webhook_flag_and_link_patterns_take_linear_time(prefix, unit):
    assert growth(lambda size: clean(prefix + unit * (size // len(unit))), 25_000, 100_000) < 10


@pytest.mark.parametrize(
    "raw, expected",
    [
        # Quoted flags.
        ('docker login "-p" FAKE r', 'docker login "-p" [REDACTED] r'),
        ("docker login '-p' 'FAKE FAKE' r", "docker login '-p' [REDACTED] r"),
        ('"docker" "login" "-p" "FAKE FAKE" "r"', '"docker" "login" "-p" [REDACTED] "r"'),
        ('mysql "-p"FAKE db', 'mysql "-p"[REDACTED] db'),
        ("sshpass '-p' FAKE ssh -p 22 h", "sshpass '-p' [REDACTED] ssh -p 22 h"),
        ("curl '-sb' a=FAKE x", "curl '-sb' [REDACTED] x"),
        ('curl "--cookie" "a=FAKE; b=FAKE" x', 'curl "--cookie" [REDACTED] x'),
        ("bash -c \"docker login '-p' FAKE\" x", "bash -c \"docker login '-p' [REDACTED]\" x"),
        ('bash -c "docker login \\"-p\\" FAKE" x', 'bash -c "docker login \\"-p\\" [REDACTED]" x'),
        ("bash -c 'curl '\\''-b'\\'' a=FAKE x' y", "bash -c 'curl '\\''-b'\\'' [REDACTED] x' y"),
        # Lists.
        ('["docker", "login", "-p", "FAKE", "r"]', '["docker", "login", "-p", "[REDACTED]", "r"]'),
        ("['docker','login','-p','FAKE','r']", "['docker','login','-p','[REDACTED]','r']"),
        ('["docker", "login", "-p=FAKE", "r"]', '["docker", "login", "-p=[REDACTED]", "r"]'),
        ('[\\"mysql\\", \\"-p\\", \\"FAKE FAKE\\", \\"db\\"]', '[\\"mysql\\", \\"-p\\", \\"[REDACTED]\\", \\"db\\"]'),
        ('["mysql", "-pFAKE FAKE", "db"]', '["mysql", "-p[REDACTED]", "db"]'),
        ("['mysqldump', '-p', 'FA\\'KE \\\"FAKE', 'db']", "['mysqldump', '-p', '[REDACTED]', 'db']"),
        ("['mariadb', '-p', f'FAKE{x}']", "['mariadb', '-p', f'[REDACTED]']"),
        (
            '["sshpass", "-p", "FAKE", "ssh", "-p", "22", "h"]',
            '["sshpass", "-p", "[REDACTED]", "ssh", "-p", "22", "h"]',
        ),
        ('["curl", "-b", "a=FAKE; b=FAKE", "x"]', '["curl", "-b", "[REDACTED]", "x"]'),
        ('["curl", "-ba=FAKE", "--cookie=b=FAKE"]', '["curl", "-b[REDACTED]", "--cookie=[REDACTED]"]'),
        (
            '[\n  "docker",\n  "login", "-u", user,\n  "-p",\n  "FAKE",\n]\nmkdir -p dir',
            '[ "docker", "login", "-u", user, "-p", "[REDACTED]", ] mkdir -p dir',
        ),
        (
            '{"command": "podman", "args": [\n"login", "-p", "FAKE"]}',
            '{"command": "podman", "args": [ "login", "-p", "[REDACTED]"]}',
        ),
        (
            "python -c 'run(['\\''mysql'\\'', '\\''-p'\\'', '\\''FAKE'\\''])' x",
            "python -c 'run(['\\''mysql'\\'', '\\''-p'\\'', '\\''[REDACTED]'\\''])' x",
        ),
        # Quoted cookie values.
        ('Cookie: a="FAKE FAKE"; b=FAKE; c="FAKE" x', "Cookie: [REDACTED] x"),
        ("Set-Cookie: a='FAKE FAKE'; Path=/\nHost: x", "Set-Cookie: [REDACTED] Host: x"),
        ('curl -H Cookie:a=\\"FAKE\\" x', "curl -H Cookie:[REDACTED] x"),
        ("curl -H Cookie:a=\\'FAKE\\' x", "curl -H Cookie:[REDACTED] x"),
        ('curl -H "Cookie: a="FAKE"" x', 'curl -H "Cookie: [REDACTED]" x'),
        ("curl -H 'Cookie: a='FAKE'' x", "curl -H 'Cookie: [REDACTED]' x"),
        ("sh -c 'curl -H \"Cookie: a='\\''FAKE'\\''\" x'", "sh -c 'curl -H \"Cookie: [REDACTED]\" x'"),
        ("curl -H 'Cookie: a='\\''FAKE'\\''' x", "curl -H 'Cookie: [REDACTED]' x"),
        ("echo 'Cookie:a=\"FAKE\"' x", "echo 'Cookie:[REDACTED]' x"),
        ('{"Cookie": "a=", "b": "c"}', '{"Cookie": "[REDACTED]", "b": "c"}'),
        # Related commands.
        ("mysqldump -u root -pFAKE db > d.sql", "mysqldump -u root -p[REDACTED] db > d.sql"),
        ("/usr/bin/mariadb -p'FAKE FAKE' db", "/usr/bin/mariadb -p[REDACTED] db"),
        ("podman login -p=FAKE r && podman run -p 8080:80 x", "podman login -p=[REDACTED] r && podman run -p 8080:80 x"),
    ],
)
def test_redacts_quoted_flags_lists_cookie_values_and_related_commands(raw, expected):
    assert clean(raw) == expected


@pytest.mark.parametrize(
    "text",
    [
        "mkdir '-p' dir",
        '["sudo", "-u", "mysql", "mkdir", "-p", "dir"]',
        '["sshpass", "-e", "ssh", "-p", "22", "h"]',
        '["docker", "run", "--name", "mysql", "-p", "3306:3306", "mysql:8"]',
        "docker run --name mariadb -p 3306:3306 mariadb:11",
        "podman run '-p' 8080:80 x",
        'mysqldump "-p" --all-databases',
        "['mariadb', '-p', '-e', 'select 1']",
        '["mysql", "-p", password]',
        "curl '-b' cookies.txt https://x.example/?a=b",
        '["curl", "--cookie", "cookies.txt", "https://x.example/?a=b"]',
        'run(["mysql", "db"]); run(["mkdir", "-p", "dir"])',
    ],
)
def test_quoted_and_listed_flags_without_a_secret_are_untouched(text):
    assert clean(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        '"-p" ', "'-p' ", '"-p", ', '"-p", "', "'-p', '", "'-p', \"- ", '"-p", \\"- ', '\\"-p\\", ', "'\\''-p'\\'' ",
        '"-b", ', "'-b', 'a ", '"-b", "a=', '"--cookie" ', '"mysql", ', '["', "[ ", ", ", ",\n", '"-p", "\\', "'mkdir', ",
        'cookie: a="', "cookie:a='", 'cookie:a=\\"', "cookie:a='\\''", '="', '"cookie: a="F', "'cookie: a='F", "; a='",
    ],
    ids=ascii,
)  # fmt: skip
@pytest.mark.parametrize(
    "prefix",
    ["", "curl mysqldump mariadb podman login ", 'cookie: a="', '"cookie: a='],
    ids=["alone", "in-command", "in-cookie", "in-quoted-cookie"],
)
def test_quoted_flag_list_and_cookie_patterns_take_linear_time(prefix, unit):
    assert growth(lambda size: clean(prefix + unit * (size // len(unit))), 32_768, 131_072) < 10


CURL_USER_FLAGS = ["-u", "-U", "-sSu", "--user", "--proxy-user"]


@pytest.mark.parametrize("flag", CURL_USER_FLAGS)
@pytest.mark.parametrize(
    "raw",
    [
        # {} is the option and FAKE the only text to hide. Quoted items keep their quotes.
        'subprocess.run(["curl", "{}", "bob:FAKE", "https://x.example"])',
        "subprocess.run(['curl', '{}', 'bob:FAKE', 'https://x.example'])",
        '["curl","{}","bob:FAKE","https://x.example"]',
        "spawn('curl', ['{}', 'bob:FAKE', 'https://x.example'])",
        'execFile("/usr/bin/curl", ["{}", "bob:FAKE"], cb)',
        "spawn('curl', ['{}', `bob:FAKE`])",
        '["curl.exe", "{}", "bob smith:FAKE FAKE", "x"]',
        "['curl', '{}', 'bob:FA\\'KE \"FAKE', 'x']",
        '[\\"curl\\", \\"{}\\", \\"bob:FAKE\\", \\"x\\"]',
        "python -c 'run(['\\''curl'\\'', '\\''{}'\\'', '\\''bob:FAKE'\\''])' x",
        '["curl", "https://x.example/?a=1&b=2", "-d", "a; b", "{}", "bob:FAKE"]',
        '[\n  "curl",\n  "-s",\n  "{}",\n  "bob:FAKE",\n  "https://x.example",\n]\nls',
        # Code inside a JSON string, where a new line is the two characters "\\n".
        '"run([\\"curl\\",\\n  \\"{}\\",\\n  \\"bob:FAKE\\"])"',
        "spawn('curl', [\r\n  '{}',\r\n  'bob:FAKE',\r\n]);",
    ],
)
def test_redacts_curl_user_passwords_in_lists(raw, flag):
    raw = raw.replace("{}", flag)
    start = raw.index("bob")
    end = next(i for i in range(raw.rindex("FAKE") + 4, len(raw)) if raw[i] in "\"'`\\")
    assert clean(raw) == " ".join((raw[:start] + "[REDACTED]" + raw[end:]).split())


@pytest.mark.parametrize("flag", ["-u", "-U", "-sSu", "--user=", "--proxy-user="])
@pytest.mark.parametrize(
    "raw, expected",
    [
        ('["curl", "{}bob:FAKE", "x"]', '["curl", "{}[REDACTED]", "x"]'),
        ("['curl', '{}bob:FAKE FAKE', 'x']", "['curl', '{}[REDACTED]', 'x']"),
        ("['curl', '{}bob:FA\\'KE', 'x']", "['curl', '{}[REDACTED]', 'x']"),
        ('[\n"curl",\n"{}bob:FAKE",\n"x"\n]', '[ "curl", "{}[REDACTED]", "x" ]'),
        ('[\\"curl\\", \\"{}bob:FAKE\\"]', '[\\"curl\\", \\"{}[REDACTED]\\"]'),
        ('[\\"curl\\", \\"{}bob:FAKE FAKE\\", \\"x\\"]', '[\\"curl\\", \\"{}[REDACTED]\\", \\"x\\"]'),
        ("[\\'curl\\', \\'{}bob:FAKE FAKE\\', \\'x\\']", "[\\'curl\\', \\'{}[REDACTED]\\', \\'x\\']"),
        ('[\\"curl\\", \\"{}bob:FA\\\\\\"KE\\", \\"x\\"]', '[\\"curl\\", \\"{}[REDACTED]\\", \\"x\\"]'),
        # An apostrophe before the option must not cut the password at "&".
        ("sh -c '[\"curl\", \"it'\\''s\", \"{}bob:FA&KE\"]'", "sh -c '[\"curl\", \"it'\\''s\", \"{}[REDACTED]\"]'"),
        ("spawn('curl', ['{}bob:FAKE'])", "spawn('curl', ['{}[REDACTED]'])"),
        ('curl "{}bob:FAKE FAKE" x', 'curl "{}[REDACTED]" x'),
        ("curl '{}bob:FAKE' x", "curl '{}[REDACTED]' x"),
    ],
)
def test_redacts_curl_user_passwords_attached_to_a_quoted_option(raw, expected, flag):
    assert clean(raw.replace("{}", flag)) == expected.replace("{}", flag)


@pytest.mark.parametrize("flag", CURL_USER_FLAGS)
@pytest.mark.parametrize(
    "raw, expected",
    [
        ('curl "{}" "bob:FAKE" x', 'curl "{}" [REDACTED] x'),
        ("curl '{}' 'bob:FAKE FAKE' x", "curl '{}' [REDACTED] x"),
        ('curl "{}" bob:FAKE x', 'curl "{}" [REDACTED] x'),
        ('"curl" "{}" \\\n "bob:FAKE" x', '"curl" "{}" \\ [REDACTED] x'),
        ('bash -c "curl \\"{}\\" \\"bob:FAKE\\" x" y', 'bash -c "curl \\"{}\\" [REDACTED] x" y'),
        ("bash -c \"curl '{}' 'bob:FAKE' x\" y", "bash -c \"curl '{}' [REDACTED] x\" y"),
    ],
)
def test_redacts_curl_user_passwords_after_a_quoted_option(raw, expected, flag):
    assert clean(raw.replace("{}", flag)) == expected.replace("{}", flag)


@pytest.mark.parametrize(
    "text",
    [
        *(
            form.replace("{}", flag)
            for flag in CURL_USER_FLAGS
            for form in [
                '["curl", "{}", "bob", "https://x.example"]',
                "spawn('curl', ['{}', 'bob', 'https://x.example'])",
                '["curl", "{}", creds_var, "https://x.example"]',
                "['curl', '{}', user_pass, 'https://x.example']",
                'curl "{}" "bob" https://x.example',
                'curl "{}" "$CREDS" https://x.example',
            ]
        ),
        '["curl", "-ubob", "https://x.example"]',
        '["curl", "--user=bob", "https://x.example"]',
        '["curl", "--proxy-user=bob", "https://x.example"]',
        '["curl", "--user-agent", "a:b", "https://x.example"]',
        '["python", "-u", "script.py"]',
        '["git", "push", "-u", "origin", "main"]',
        '["git", "push", "-u", "origin", "main:dev"]',
        '["docker", "run", "-u", "1000:1000", "x"]',
        "['docker', 'run', '--user', '1000:1000', 'x']",
        'run(["curl", "x"]); run(["docker", "run", "-u", "1000:1000", "x"])',
    ],
)
def test_user_options_without_a_curl_password_are_untouched(text):
    assert clean(text) == text


def test_a_user_name_does_not_hide_a_later_secret():
    # The missing quote makes the name run to the end of the text.
    assert "FAKE" not in clean('curl "-u" "bob -b a=FAKE')
    assert "FAKE" not in clean('["curl", "-u", "bob", "-u", "bob:FAKE", "-b", "a=FAKE"]')


@pytest.mark.parametrize(
    "unit",
    [
        '"-u", ', "'-u', '", '"-u", "a', '"-u", "a:', "'-u', \"- ", '\\"-u\\", ', "'\\''-u'\\'' ", '"-u" ', "'-u' ", '-u"a"',
        '"-ua', "'-ua\\'", '"--user=', "'--user=a:", '"--user", "', '"--proxy-user", "a:b", ', '"--proxy-user" ', '"-u", `', '"-u", `a:',
        '"-u", "\\', '"-u",\n', '"curl", "-u", ', '["curl", "-u", "bob"], ', '["curl", "-u", "bob:FAKE"], ',
    ],
    ids=ascii,
)  # fmt: skip
@pytest.mark.parametrize("prefix", ["", "curl "], ids=["alone", "in-command"])
def test_curl_user_patterns_take_linear_time(prefix, unit):
    assert growth(lambda size: clean(prefix + unit * (size // len(unit))), 32_768, 131_072) < 10

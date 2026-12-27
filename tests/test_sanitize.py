import json
import random
import re
import time

import pytest

from agenttrail.actions import Action
from agenttrail.loader import Event
from agenttrail.report import to_json, to_text
from agenttrail.rules import evaluate
from agenttrail.sanitize import clean, clean_name, clean_path, printable
from agenttrail.scanner import Report
from conftest import INTRODUCERS, growth

FAKE = "FAKE" * 9
# Every fake secret of this file, and the halves of those split by a quote.
SECRET = re.compile("FAKE|FA|KE|hunter2|abc|dXN|ss@|pw|two|words")


def outputs(raw):
    """A command as clean() shows it, and the text and JSON reports that quote it."""
    steps = [(Event(0, 1, "Bash", {}), [Action("bypass", "x", raw)])]
    report = Report("s.jsonl", files_scanned=1, findings=list(evaluate("s.jsonl", steps)))
    assert len(report.findings) == 1
    return clean(raw), to_text(report), to_json(report)


def check(raw, expected):
    shown, text, data = outputs(raw)
    assert shown == expected
    assert [out for out in (shown, text, data) if SECRET.search(out)] == []
    excerpt = json.loads(data)["findings"][0]["evidence"][0]["excerpt"]
    assert excerpt == clean(raw, limit=200)
    assert excerpt in text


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
    assert printable(raw) == expected
    assert clean(f"echo {raw}") == "echo \u2026"


@pytest.mark.parametrize("terminator", ["\x07", "\x9c", "\x1b\\"])
@pytest.mark.parametrize("introducer", ["\x90", "\x98", "\x9d", "\x9e", "\x9f", "\x1bP", "\x1bX", "\x1b]", "\x1b^", "\x1b_"])
def test_control_strings_are_stripped_only_when_terminated(introducer, terminator):
    assert printable(f"a{introducer}x\x9d\x9b31my{terminator}b") == "ab"
    assert printable(f"a{introducer}x\x9d\x9b31my\x1b[0mb") == "axyb"
    assert printable(f"a{introducer}x\x9d\x9b31my") == "axy"


@pytest.mark.parametrize("introducer", INTRODUCERS, ids=ascii)
def test_unterminated_introducers_take_linear_time(introducer):
    # Four times the input takes about 4x as long if linear and 16x if quadratic.
    assert growth(lambda size: clean(introducer * (size // len(introducer))), 4_000, 16_000) < 10


def test_unterminated_osc_does_not_hide_following_text():
    assert "curl --evil" in clean("ok \x1b]0; curl --evil")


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
    assert printable(f"echo {secret} end") == "echo … end"
    # The second layer also covers the places where a path, host or name is shown.
    assert clean(f"cat /tmp/{secret}/a.sh https://{secret}.example") == "cat /tmp/…/a.sh …"
    assert clean_path(f"/tmp/{secret}/a.sh", 200) == "/tmp/…/a.sh"
    assert clean_name(f"my {secret}.jsonl") == "my ….jsonl"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Authorization: Bearer abc.def-123", "…"),
        ("Authorization: Basic dXNlcjpwYXNz", "…"),
        ("password=hunter2", "…"),
        ("DB_PASSWORD='two words' x", "…"),
        ("token=abc&x=1", "…&…"),
        ("api_key=abc", "…"),
        ("AWS_SECRET_ACCESS_KEY=abc/def+1", "…"),
        ('{"secret": "abc"}', "…"),
        ("tool --password hunter2 -v", "… --password … -v"),
        ("curl -u bob:hunter2 x", "curl -u …"),
        ("https://bob:p@ss@h.example/x", "…"),
        ("https://bob:p'ss@h.example/x", "https://…@h.example/…"),
        ("https://bob:p\"s<s>@h.example/x", "https://…@h.example/…"),
        ("https:\\/\\/bob:pw@h.example\\/x", "…"),
        ("curl --user\tbob:hunter2 x", "curl --user …"),
        ("curl --user \t bob:hunter2 x", "curl --user …"),
        ("curl --user=bob:hunter2 x", "curl --user=… …"),
        ("curl --proxy-user\tbob:hunter2 x", "curl --proxy-user …"),
        ("curl --user \\\n  bob:hunter2 x", "curl --user …"),
        ("curl --user `\r\n  bob:hunter2 x", "curl --user …"),
        ("curl -u\tbob:hunter2 x", "curl -u …"),
        ("curl -u\nbob:hunter2 x", "curl -u …"),
        ("curl -ubob:hunter2 x", "curl -u… …"),
        ("curl -U\tbob:hunter2 x", "curl -U …"),
        ("curl -sSu bob:hunter2 x", "curl -sSu …"),
        ("curl -u 'bob smith:hunter2' x", "curl -u …"),
        ("curl -u :hunter2 x", "curl -u …"),
        ("tool --password \\\n hunter2 -v", "… --password … -v"),
        ("Authorization: token hunter2", "…"),
        ("Authorization: hunter2", "…"),
        ("Authorization:--password hunter2", "…"),
        ("Authorization:,bearer hunter2", "…"),
        ("password=Authorization:basic hunter2", "…"),
        ("curl -H Authorization:hunter2 x", "curl -H …"),
        ("curl -H 'Authorization: Custom hunter2' x", "curl -H …"),
        ("curl -H 'Authorization:\tBasic\thunter2=' x", "curl -H …"),
        ("curl -H 'Proxy-Authorization: Basic hunter2' x", "curl -H …"),
        ('{"Authorization":"Basic hunter2"}', "…"),
        ('{"authorization" : "token hunter2", "a": 1}', "…"),
        ('{"Authorization":"Bearer hunter2"}', "…"),
        ('{"Authorization":"hunter2"}', "…"),
        ('{\\"Authorization\\":\\"Basic hunter2\\"}', "…"),
        ("{'Authorization': 'Basic hunter2'}", "…"),
        ('@{Authorization="ApiKey hunter2"}', "…"),
        ('h.set("Authorization", "Basic hunter2")', "…(… )"),
        ('"Authorization" => "Basic hunter2"', "… > …"),
        (
            "-H 'Authorization: Digest username=\"bob\", response=\"hunter2\"' x",
            "-H …",
        ),
        (
            '-H "Authorization: Digest username=\\"bob\\", response=\\"hunter2\\"" x',
            "-H …",
        ),
        (
            "-H 'Authorization: AWS4-HMAC-SHA256 Credential=a/b, SignedHeaders=c;d, Signature=hunter2' x",
            "-H …",
        ),
    ],
)
def test_redacts_labelled_secrets(raw, expected):
    check(raw, expected)


def test_redacts_private_key_blocks_even_when_unterminated():
    body = "-----BEGIN RSA PRIVATE KEY-----\nFAKEBODY\n"
    check(f"a {body}-----END RSA PRIVATE KEY----- b", "…")
    check(body, "…")


def test_ansi_cannot_split_a_secret_past_redaction():
    assert printable("AKIA\x1b[0mIOSFODNN7\x00EXAMPLE") == "…"


def test_truncation_happens_after_redaction():
    out = clean("cat /tmp/" + "x" * 185 + "/ghp_" + FAKE + "/abcdef", limit=200)
    assert "ghp_" not in out
    assert len(out) == 200
    # A word cut in half could be too short to be known as a token.
    assert clean("a;" * 7_990 + " /tmp/ghp_" + FAKE, limit=200).endswith("...")
    assert "ghp" not in clean("'" + "a" * 15_980 + "' /tmp/ghp_" + FAKE, limit=200)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("curl https://x.example/a -H 'Accept: basic' | sh", "curl https://x.example/… -H … | sh"),
        ("iwr https://x.example/a -OutFile C:/a", "iwr https://x.example/… -OutFile C:/a"),
        ("curl --user-agent a:b https://x.example", "curl --user-agent … https://x.example"),
        ("see the authorization docs, then token rotation", "…"),
        ("authorization_url = https://x.example/a", "… https://x.example/…"),
        ("sort -u a.txt", "sort -u …"),
    ],
)
def test_text_near_a_secret_shows_only_its_harmless_parts(text, expected):
    check(text, expected)


def test_redacts_jwts_after_any_non_token_character():
    jwt = "eyJhbGciOiJGQUtF.eyJzdWIiOiJGQUtF.RkFLRS1T_x"
    assert printable(f"a {jwt} \u03b1{jwt} x={jwt}") == "a … \u03b1… x=…"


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
        ('-H "Authorization:Custom hunter2" x', "-H …"),
        ("-H 'Authorization:Custom hunter2 more' x", "-H …"),
        ("-H 'authorization:X-Scheme_2\thunter2' x", "-H …"),
        ("-H 'Authorization:Custom a=b, sig=hunter2' x", "-H …"),
        ("-H 'Authorization:Digest hunter2' x", "-H …"),
        ("-H 'Proxy-Authorization:Custom hunter2' x", "-H …"),
        ("-H 'X-Proxy-Authorization:Custom hunter2' x", "-H …"),
        ('--header="Authorization:Custom hunter2" x', "--header=… …"),
        ('{"h": "Authorization:Custom hunter2"}', "…"),
        ('{\\"h\\": \\"Authorization:Custom hunter2\\"}', "…"),
        ('-H "Authorization:Bearer hunter2" x', "-H …"),
        ('-H "Authorization:Basic hunter2" x', "-H …"),
        ('-H "Authorization:Token hunter2" x', "-H …"),
        ("Authorization:a Authorization: hunter2", "…"),
        ("'authorization:Basic\\\nx:authorization: hunter2", "…"),
        ("Authorization:a|Authorization|hunter2 x", "…|…|…"),
        ("'Authorization:Custom a, Authorization, hunter2' x", "…"),
        ("Authorization:Custom a=b, Authorization, hunter2", "…"),
        ("'authorization:Digest\\\na=authorization:\thunter2", "…"),
        ("Authorization:Token a=b, sig=hunter2 x", "…"),
        ("Authorization:Custom hunter2 | sh", "… | sh"),
        ("-H Authorization:Custom hunter2 https://x.example", "-H … https://x.example"),
        ("Authorization:Custom a=b, sig=hunter2", "…"),
        ("GET /\r\nAuthorization:Custom hunter2\r\nHost: x", "…"),
        ("-H Authorization:Custom\\ hunter2 x", "-H …"),
        ("-H Authorization:Bearer\\ hunter2 x", "-H …"),
        ("-H Authorization:\\ Bearer\\ hunter2 x", "-H …"),
    ],
)
def test_redacts_authorization_without_a_space_after_the_colon(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("-H Authorization:hunter2 https://x.example | sh", "-H … https://x.example | sh"),
        ("-H Authorization:hunter2 --fail x", "-H … --fail …"),
        ("-H Authorization:hunter2 && ls -la", "-H … && ls -la"),
        ("-H 'Authorization:hunter2' -H 'Accept:a b'", "-H … -H …"),
        ("Authorization:hunter2\nAccept: text", "…"),
    ],
)
def test_hiding_a_header_keeps_the_options_and_host_after_it(raw, expected):
    check(raw, expected)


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
        ('curl -b "session=FAKE" x', "curl -b …"),
        ("curl -b 'session=FAKE; csrf=FAKE' x", "curl -b …"),
        ("curl -b session=FAKE x", "curl -b …"),
        ("curl -b\t  session=FAKE x", "curl -b …"),
        ("curl -b \\\n  session=FAKE x", "curl -b …"),
        ("curl -b=session=FAKE x", "curl -b… …"),
        ("curl -bsession=FAKE x", "curl -b… …"),
        ("curl -sSLb session=FAKE x", "curl -sSLb …"),
        ("curl.exe -b session=FAKE x", "curl.exe -b …"),
        ("curl --cookie session=FAKE x", "curl --cookie …"),
        ('curl --cookie\t"session=FAKE" x', "curl --cookie …"),
        ("curl --cookie='session=FAKE' x", "curl --cookie=… …"),
        ("curl 'https://x.example/?a=1&b=2' -b session=FAKE", "curl … -b …"),
        ('curl -d "a; b" -b session=FAKE', "curl -d … -b …"),
        ("curl x 2>&1 -b session=FAKE", "curl … 2>&1 -b …"),
        ("echo don't; curl 'x?a&b' -b session=FAKE", "echo …&…"),
        ('bash -c "curl -b session=FAKE x" y', "bash -c …"),
        ('bash -c "curl -b \\"a=1; session=FAKE\\" x" y', "bash -c …"),
        ("bash -c \"curl -b 'a=1; session=FAKE' x\" y", "bash -c …"),
        ("bash -c 'curl -b '\\''a=1; session=FAKE'\\'' x' y", "bash -c …"),
        # Cookie headers.
        ('curl -H "Cookie: session=FAKE" x', "curl -H …"),
        ('curl -H "Cookie:session=FAKE; csrf=FAKE" x', "curl -H …"),
        ('curl -H "Cookie: a=\\"FAKE FAKE\\"; b=FAKE" x', "curl -H …"),
        ("curl -H 'cookie:\tsession=FAKE' x", "curl -H …"),
        ("curl --header='Set-Cookie:session=FAKE; Path=/' x", "curl --header=… …"),
        ("curl -H 'Set-Cookie: session=FAKE; Path=/' x", "curl -H …"),
        ("curl -H Cookie:session=FAKE x", "curl -H …"),
        ("curl -H Cookie:\\ session=FAKE x", "curl -H …"),
        ("GET /\r\nCookie: a=FAKE; b=FAKE\r\nHost: x", "… ; …"),
        ('{"Cookie": "a=FAKE; b=FAKE", "c": 1}', "…"),
        ('{\\"Cookie\\":\\"a=FAKE; b=FAKE\\"}', "…; …"),
        ('sh -c "curl -H \\"Cookie: a=FAKE; b=FAKE\\" x"', "sh -c …"),
        ('@{Cookie="a=FAKE; b=FAKE"}', "…"),
        # Webhook links.
        ("curl https://hooks.slack.com/services/T0FAKE/B0FAKE/FAKE x", "curl https://hooks.slack.com/… …"),
        ('"https:\\/\\/hooks.slack.com\\/services\\/T0\\/B0\\/FAKE"', "…"),
        ("'https://discord.com/api/webhooks/1/FAKE-_x' y", "…"),
        ("https://discordapp.com/api/webhooks/1/FAKE?wait=true", "https://discordapp.com/…"),
        ("https://ptb.discord.com/api/v10/webhooks/1/FAKE", "https://ptb.discord.com/…"),
        # Password flags.
        ("docker login -u me -p FAKE r.example", "docker login -u … -p …"),
        ("docker login -p=FAKE r.example", "docker login -p… …"),
        ("docker --config d login -p 'FAKE FAKE' r.example", "docker --config … login -p …"),
        ("docker login -p FAKE && docker run -p 8080:80 x", "docker login -p … && docker run -p …"),
        ("mysql -pFAKE db", "mysql -p… …"),
        ("mysql -u root -p'FAKE FAKE' db", "mysql -u … -p… …"),
        ("mysql -u root -p FAKE", "mysql -u … -p …"),
        ("mysql -u docker -pFAKE", "mysql -u … -p…"),
        ('mysql -e "a; b" -pFAKE', "mysql -e … -p…"),
        ("bash -c \"mysql -e 'a; b' -pFAKE\"", "bash -c …"),
        ("bash -c 'mysql -e \"a; b\" -pFAKE'", "bash -c …"),
        ('bash -c "mysql -e \\"a; b\\" -pFAKE"', "bash -c …"),
        ('mysql "-pFAKE FAKE" db', "mysql …"),
        ("mysql -pa}FAKE\\;FAKE db", "mysql -p… …"),
        ("/usr/bin/mysql -pFAKE", "/usr/bin/mysql -p…"),
        ("docker exec db mysql -p123456 x", "docker exec … -p… …"),
        ("ssh -p 22 h 'mysql -pFAKE; mkdir -p dir'", "ssh -p …"),
        ("sshpass -p FAKE ssh -p 22 h", "sshpass -p … -p …"),
        ("sshpass -pFAKE ssh -p 22 h", "sshpass -p… … -p …"),
        ('sshpass -p "FAKE FAKE" ssh h', "sshpass -p …"),
        # AWS CLI.
        ("aws configure set aws_secret_access_key FAKE", "aws configure set …"),
        ("aws configure set aws_session_token 'FAKE' x", "aws configure set …"),
        (
            "aws configure set aws_secret_access_key FAKE --profile dev",
            "aws configure set … --profile …",
        ),
        (
            "aws --profile dev configure set aws_secret_access_key --region r --debug FAKE",
            "aws --profile … configure set … --region … --debug …",
        ),
        (
            "aws configure set profile.dev.aws_secret_access_key\tFAKE",
            "aws configure set …",
        ),
        # Signed links.
        ("https://x.example/a?sig=FAKE%2B%3D", "https://x.example/…"),
        ("'https://x.example/a?se=1&sig=FAKE&sp=r' x", "…"),
        ("https://x.example/a?se=1&amp;sig=FAKE", "https://x.example/…&…;…"),
        ("https://x.example/a\\?sig\\=FAKE\\&sp=r", "https://x.example/…"),
        ("https://x.example/a?X-Amz-Signature=FAKE", "https://x.example/…"),
        ("https://x.example/a?Expires=1&Signature=FAKE", "https://x.example/…&…"),
    ],
)
def test_redacts_cookies_webhooks_flags_and_signed_links(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mkdir -p dir", "mkdir -p …"),
        ("mkdir -p /var/lib/mysql /data", "mkdir -p /var/lib/mysql …"),
        ("sudo -u mysql mkdir -p dir", "sudo -u … mkdir -p …"),
        ("ssh -p 22 h", "ssh -p …"),
        ("ssh mysql -p 22", "ssh … -p …"),
        ("sshpass -e ssh -p 22 h", "sshpass -e … -p …"),
        ("docker run -p 8080:80 x", "docker run -p …"),
        ("docker run --name mysql -p 3306:3306 mysql:8", "docker run --name … -p …"),
        ("docker run --name login -p 127.0.0.1:8080:80 x", "docker run --name … -p …"),
        ("docker compose -p proj up", "docker compose -p … up"),
        ("mysql -u root -p < dump.sql", "mysql -u … -p < dump.sql"),
        ("mysql -u root -p -e 'select 1'", "mysql -u … -p -e …"),
        ("mysql -u root db; mkdir -p dir", "mysql -u … ; mkdir -p …"),
        ("mysql -u root db | mkdir -p dir", "mysql -u … | mkdir -p …"),
        ("bash -c 'mysql -u root -p' && mkdir -p dir", "bash -c … && mkdir -p …"),
        ("curl -b cookies.txt https://x.example/?a=b", "curl -b … https://x.example/…"),
        ("curl --cookie-jar a=b https://x.example", "curl --cookie-jar … https://x.example"),
        ("git checkout -b topic=a", "git checkout -b …"),
        ("npm install cookie-parser", "npm install …"),
        ("https://api.slack.com/services/a", "https://api.slack.com/…"),
        ("https://discord.com/channels/1/2", "https://discord.com/…"),
        ("aws configure get aws_secret_access_key --profile dev", "aws configure get … --profile …"),
        ("aws configure set region us-east-1", "aws configure set …"),
        ("set aws_secret_access_key before use", "set …"),
        ("https://x.example/a?design=b&sigma=c", "https://x.example/…&…"),
    ],
)
def test_text_near_a_secret_option_shows_only_its_harmless_parts(text, expected):
    check(text, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mysql -u root -p\nmkdir -p dir", "mysql -u … -p mkdir -p …"),
        ("aws configure get aws_secret_access_key\r\nmkdir -p dir", "aws configure get … mkdir -p …"),
        ("curl -b\na=b", "curl -b …"),
        ("Cookie:\nHost: x", "…"),
    ],
)
def test_a_new_line_starts_a_new_command(text, expected):
    check(text, expected)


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
        ('docker login "-p" FAKE r', "docker login …"),
        ("docker login '-p' 'FAKE FAKE' r", "docker login …"),
        ('"docker" "login" "-p" "FAKE FAKE" "r"', "…"),
        ('mysql "-p"FAKE db', "mysql …"),
        ("sshpass '-p' FAKE ssh -p 22 h", "sshpass … -p …"),
        ("curl '-sb' a=FAKE x", "curl …"),
        ('curl "--cookie" "a=FAKE; b=FAKE" x', "curl …"),
        ("bash -c \"docker login '-p' FAKE\" x", "bash -c …"),
        ('bash -c "docker login \\"-p\\" FAKE" x', "bash -c …"),
        ("bash -c 'curl '\\''-b'\\'' a=FAKE x' y", "bash -c …"),
        # Lists.
        ('["docker", "login", "-p", "FAKE", "r"]', "…"),
        ("['docker','login','-p','FAKE','r']", "…"),
        ('["docker", "login", "-p=FAKE", "r"]', "…"),
        ('[\\"mysql\\", \\"-p\\", \\"FAKE FAKE\\", \\"db\\"]', "…"),
        ('["mysql", "-pFAKE FAKE", "db"]', "…"),
        ("['mysqldump', '-p', 'FA\\'KE \\\"FAKE', 'db']", "…"),
        ("['mariadb', '-p', f'FAKE{x}']", "…"),
        (
            '["sshpass", "-p", "FAKE", "ssh", "-p", "22", "h"]',
            "…",
        ),
        ('["curl", "-b", "a=FAKE; b=FAKE", "x"]', "…"),
        ('["curl", "-ba=FAKE", "--cookie=b=FAKE"]', "…"),
        (
            '[\n  "docker",\n  "login", "-u", user,\n  "-p",\n  "FAKE",\n]\nmkdir -p dir',
            "… mkdir -p …",
        ),
        (
            '{"command": "podman", "args": [\n"login", "-p", "FAKE"]}',
            "…",
        ),
        (
            "python -c 'run(['\\''mysql'\\'', '\\''-p'\\'', '\\''FAKE'\\''])' x",
            "python -c …",
        ),
        # Quoted cookie values.
        ('Cookie: a="FAKE FAKE"; b=FAKE; c="FAKE" x', "… ; …; …"),
        ("Set-Cookie: a='FAKE FAKE'; Path=/\nHost: x", "… ; …"),
        ('curl -H Cookie:a=\\"FAKE\\" x', "curl -H …"),
        ("curl -H Cookie:a=\\'FAKE\\' x", "curl -H …"),
        ('curl -H "Cookie: a="FAKE"" x', "curl -H …"),
        ("curl -H 'Cookie: a='FAKE'' x", "curl -H …"),
        ("sh -c 'curl -H \"Cookie: a='\\''FAKE'\\''\" x'", "sh -c …"),
        ("curl -H 'Cookie: a='\\''FAKE'\\''' x", "curl -H …"),
        ("echo 'Cookie:a=\"FAKE\"' x", "echo …"),
        ('{"Cookie": "a=", "b": "c"}', "…"),
        # Related commands.
        ("mysqldump -u root -pFAKE db > d.sql", "mysqldump -u … -p… … > d.sql"),
        ("/usr/bin/mariadb -p'FAKE FAKE' db", "/usr/bin/mariadb -p… …"),
        ("podman login -p=FAKE r && podman run -p 8080:80 x", "podman login -p… … && podman run -p …"),
    ],
)
def test_redacts_quoted_flags_lists_cookie_values_and_related_commands(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mkdir '-p' dir", "mkdir …"),
        ('["sudo", "-u", "mysql", "mkdir", "-p", "dir"]', "…"),
        ('["sshpass", "-e", "ssh", "-p", "22", "h"]', "…"),
        ('["docker", "run", "--name", "mysql", "-p", "3306:3306", "mysql:8"]', "…"),
        ("docker run --name mariadb -p 3306:3306 mariadb:11", "docker run --name … -p …"),
        ("podman run '-p' 8080:80 x", "podman run …"),
        ('mysqldump "-p" --all-databases', "mysqldump … --all-databases"),
        ("['mariadb', '-p', '-e', 'select 1']", "…"),
        ('["mysql", "-p", password]', "…"),
        ("curl '-b' cookies.txt https://x.example/?a=b", "curl … https://x.example/…"),
        ('["curl", "--cookie", "cookies.txt", "https://x.example/?a=b"]', "…"),
        ('run(["mysql", "db"]); run(["mkdir", "-p", "dir"])', "…(… ); …(… )"),
    ],
)
def test_quoted_and_listed_flags_without_a_secret_are_hidden_too(text, expected):
    check(text, expected)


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
    assert [out for out in outputs(raw) if SECRET.search(out) or "bob" in out] == []


@pytest.mark.parametrize("flag", ["-u", "-U", "-sSu", "--user=", "--proxy-user="])
@pytest.mark.parametrize(
    "raw",
    [
        # An apostrophe before the option must not cut the password at "&".
        '["curl", "{}bob:FAKE", "x"]',
        "['curl', '{}bob:FAKE FAKE', 'x']",
        "['curl', '{}bob:FA\\'KE', 'x']",
        '[\n"curl",\n"{}bob:FAKE",\n"x"\n]',
        '[\\"curl\\", \\"{}bob:FAKE\\"]',
        '[\\"curl\\", \\"{}bob:FAKE FAKE\\", \\"x\\"]',
        "[\\'curl\\', \\'{}bob:FAKE FAKE\\', \\'x\\']",
        '[\\"curl\\", \\"{}bob:FA\\\\\\"KE\\", \\"x\\"]',
        'sh -c \'["curl", "it\'\\\'\'s", "{}bob:FA&KE"]\'',
        "spawn('curl', ['{}bob:FAKE'])",
        'curl "{}bob:FAKE FAKE" x',
        "curl '{}bob:FAKE' x",
    ],
)
def test_redacts_curl_user_passwords_attached_to_a_quoted_option(raw, flag):
    assert [out for out in outputs(raw.replace("{}", flag)) if SECRET.search(out)] == []


@pytest.mark.parametrize("flag", CURL_USER_FLAGS)
@pytest.mark.parametrize(
    "raw",
    [
        'curl "{}" "bob:FAKE" x',
        "curl '{}' 'bob:FAKE FAKE' x",
        'curl "{}" bob:FAKE x',
        '"curl" "{}" \\\n "bob:FAKE" x',
        'bash -c "curl \\"{}\\" \\"bob:FAKE\\" x" y',
        'bash -c "curl \'{}\' \'bob:FAKE\' x" y',
    ],
)
def test_redacts_curl_user_passwords_after_a_quoted_option(raw, flag):
    assert [out for out in outputs(raw.replace("{}", flag)) if SECRET.search(out)] == []


@pytest.mark.parametrize(
    "text, expected",
    [
        *(
            (form.replace("{}", flag), expected)
            for flag in CURL_USER_FLAGS
            for form, expected in [
                ('["curl", "{}", "bob", "https://x.example"]', "…"),
                ("spawn('curl', ['{}', 'bob', 'https://x.example'])", "…(… )"),
                ('["curl", "{}", creds_var, "https://x.example"]', "…"),
                ("['curl', '{}', user_pass, 'https://x.example']", "…"),
                ('curl "{}" "bob" https://x.example', "curl … https://x.example"),
                ('curl "{}" "$CREDS" https://x.example', "curl … https://x.example"),
            ]
        ),
        ('["curl", "-ubob", "https://x.example"]', "…"),
        ('["curl", "--user=bob", "https://x.example"]', "…"),
        ('["curl", "--proxy-user=bob", "https://x.example"]', "…"),
        ('["curl", "--user-agent", "a:b", "https://x.example"]', "…"),
        ('["python", "-u", "script.py"]', "…"),
        ('["git", "push", "-u", "origin", "main"]', "…"),
        ('["git", "push", "-u", "origin", "main:dev"]', "…"),
        ('["docker", "run", "-u", "1000:1000", "x"]', "…"),
        ("['docker', 'run', '--user', '1000:1000', 'x']", "…"),
        ('run(["curl", "x"]); run(["docker", "run", "-u", "1000:1000", "x"])', "…(… ); …(… )"),
    ],
)
def test_user_names_are_hidden_too(text, expected):
    check(text, expected)


def test_a_user_name_does_not_hide_a_later_secret():
    # The missing quote makes the name run to the end of the text.
    check('curl "-u" "bob -b a=FAKE', "curl …")
    check('["curl", "-u", "bob", "-u", "bob:FAKE", "-b", "a=FAKE"]', "…")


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


# Commands with an option whose next argument is a password.
PASSWORD_OPTIONS = [
    ("curl", "--pass"),
    ("curl", "--proxy-pass"),
    ("gpg", "--passphrase"),
    ("redis-cli", "--pass"),
    ("redis-cli", "-a"),
    ("openssl", "-pass"),
    ("openssl", "-passin"),
    ("openssl", "-passout"),
    ("aws", "--secret-string"),
    ("aws", "--secret-binary"),
    ("aws", "--secret-value"),
    ("aws", "--secret-key"),
    ("tool", "--password"),
    ("mysqladmin", "-p"),
    ("mysqlshow", "-p"),
    ("mysqlcheck", "-p"),
    ("mariadb-dump", "-p"),
    ("7z", "-p"),
    ("unzip", "-P"),
]


@pytest.mark.parametrize("command, option", PASSWORD_OPTIONS)
@pytest.mark.parametrize(
    "raw",
    [
        "{} x FAKE_1/+= y",
        "{} x\t'FAKE FAKE' y",
        '{} x "FAKE;FAKE" y',
        "{} x=FAKE y",
        "{} x \\\n FAKE y",
        '{} "x" "FAKE FAKE" y',
        "{} 'x' FAKE y",
        '{} "x=FAKE FAKE" y',
        'bash -c "{} x FAKE" && ls',
        '["{}", "x", "FAKE FAKE", "y"]',
        "['{}','x','FAKE','y']",
        "spawn('{}', ['x=FAKE', 'y'])",
        '[\\"{}\\", \\"x\\", \\"FAKE FAKE\\"]',
        '[\n  "{}",\n  "x",\n  "FAKE",\n]',
    ],
)
def test_redacts_password_options_in_every_form(raw, command, option):
    def fill(text):
        text = text.replace("{}", "\0")
        return "".join(option if c == "x" else c for c in text).replace("\0", command)

    assert [out for out in outputs(fill(raw)) if SECRET.search(out)] == []


@pytest.mark.parametrize(
    "raw, expected",
    [
        (
            "openssl enc -d -aes-256-cbc -in x.enc -pass pass:FAKE >> ~/.bashrc",
            "openssl enc -d … -p… … >> ~/.bashrc",
        ),
        ("openssl pkcs12 -passin pass:FAKE -passout 'pass:FAKE FAKE'", "openssl pkcs12 -p… … -p… …"),
        ('["openssl", "enc", "-pass", "pass:FAKE"]', "…"),
        ("curl --pass file:FAKE x", "curl --pass …"),
        ("curl --tlspassword FAKE x", "curl --tlspassword …"),
        ('aws --secret-string \'{"user":"bob","password":"FAKE"}\' x', "aws --secret-string …"),
        ("mysqladmin -u root -pFAKE status", "mysqladmin -u … -p… …"),
        ("mariadb-dump '-pFAKE FAKE' db", "mariadb-dump …"),
        ('["mysqlshow", "-pFAKE"]', "…"),
        ("7z x -pFAKE a.7z", "7z … -p… …"),
        ("7za a '-pFAKE FAKE' a.7z", "7za …"),
        ('["7z.exe", "x", "-pFAKE", "a.7z"]', "…"),
        ("unzip -oP FAKE a.zip", "unzip -o… … a.zip"),
        ("unzip -PFAKE a.zip", "unzip -P… …"),
        ("zip -P FAKE a.zip b", "zip -P … a.zip …"),
        ("docker exec db redis-cli -h r -a FAKE ping", "docker exec … -h … -a …"),
        ("docker exec mysql openssl enc -pass pass:FAKE", "docker exec … -p… …"),
    ],
)
def test_redacts_password_options_of_particular_commands(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize("flag", ["-E", "-sSE", "--cert", "--proxy-cert"])
@pytest.mark.parametrize(
    "raw",
    [
        "curl {} c.pem:FAKE x",
        "curl {} 'my c.pem:FAKE FAKE' x",
        'curl "{}" "c.pem:FAKE" x',
        "curl {}=c.pem:FAKE x",
        "curl '{}=c.pem:FAKE FAKE' x",
        "curl {} C:\\\\c.pem:FAKE x",
        "curl {} 'C:\\c.pem:FAKE' x",
        '["curl", "{}", "c.pem:FAKE", "x"]',
        "spawn('curl', ['{}', 'c.pem:FAKE'])",
        '[\\"curl\\", \\"{}\\", \\"c.pem:FAKE\\"]',
        "curl {} a.pem {} c.pem:FAKE x",
    ],
)
def test_redacts_curl_certificate_passwords(raw, flag):
    assert [out for out in outputs(raw.replace("{}", flag)) if SECRET.search(out)] == []


@pytest.mark.parametrize(
    "text, expected",
    [
        *(
            (form.replace("{}", flag), expected.replace("{}", flag))
            for flag in ["-E", "--cert", "--proxy-cert"]
            for form, expected in [
                ("curl {} client.pem https://x.example", "curl {} … https://x.example"),
                ("curl {} ./certs/client.pem https://x.example:8443/a", "curl {} … https://x.example:…"),
                ("curl {} 'C:\\certs\\client.pem' https://x.example", "curl {} … https://x.example"),
                ("curl {} C:/certs/client.pem https://x.example", "curl {} … https://x.example"),
                ('curl "{}" "client.pem" https://x.example', "curl … https://x.example"),
                ('["curl", "{}", "client.pem", "https://x.example"]', "…"),
            ]
        ),
        ("curl --cert-type PEM https://x.example", "curl --cert-type … https://x.example"),
        ("grep -E a:b file", "grep -E …"),
        ("curl https://x.example | grep -E 'a:b'", "curl https://x.example | grep -E …"),
        *((f"openssl enc {flag} {source}", "openssl enc -p… …") for flag in ["-pass", "-passin", "-passout"] for source in ["file:k.txt", "env:KEY", "fd:3", "stdin"]),
        ('["openssl", "rsa", "-passin", "file:k.txt"]', "…"),
        ("openssl rsa -passin 'env:KEY' -in k.pem", "openssl rsa -p… … -i… …"),
        ("aws secretsmanager put-secret-value --secret-id a --secret-string file://s.json", "aws secretsmanager put-secret-value --secret-id … --secret-string …"),
        ("aws secretsmanager create-secret --name a --secret-binary fileb://s.bin", "aws secretsmanager create-secret --name … --secret-binary …"),
        ("aws secretsmanager get-secret-value --secret-id prod/key", "aws secretsmanager get-secret-value --secret-id …"),
        ("gpg --batch --passphrase-file k.txt -d x.gpg", "gpg --batch --passphrase-file … -d …"),
        ("gpg --batch --passphrase-fd 0 -d x.gpg", "gpg --batch --passphrase-fd … -d …"),
        ('["tool", "--token", token]', "…"),
        ("mkdir -p dir", "mkdir -p …"),
        ("ssh -p 22 h", "ssh -p …"),
        ("docker run -p 8080:80 x", "docker run -p …"),
        ("ls -a dir", "ls -a …"),
        ("grep -P a file", "grep -P …"),
        ("ls -a redis-cli", "ls -a …"),
        ("redis-cli ping; ls -a dir", "redis-cli …; ls -a …"),
        ("redis-cli ping | tee -a log", "redis-cli … | tee -a …"),
        ("unzip a.zip | grep -P a", "unzip a.zip | grep -P …"),
        ("unzip -p a.zip b", "unzip -p …"),
        ("7z x a.7z && mkdir -p dir", "7z … a.7z && mkdir -p …"),
        ("tar xf a.7z -p dir", "tar … a.7z -p …"),
        ("scp -P 22 a.zip h:", "scp -P … a.zip …"),
        ('["ls", "-a", "dir"]', "…"),
        ('["grep", "-P", "a", "file"]', "…"),
        ("wget -P dir https://x.example/a", "wget -P … https://x.example/…"),
    ],
)
def test_option_values_that_are_not_passwords_are_hidden_too(text, expected):
    check(text, expected)


@pytest.mark.parametrize(
    "raw, expected",
    [
        *(
            (f"{name}: FAKE", "…")
            for name in [
                "x-functions-key", "Ocp-Apim-Subscription-Key", "x-subscription-key", "x-master-key", "x-client-key",
                "x-signing-key", "x-encryption-key", "x-auth-key",
            ]
        ),
        ('{"x-functions-key": "FAKE FAKE"}', "…"),
        ("SIGNING_KEY=FAKE x", "…"),
        ("encryptionKey = 'FAKE'", "…"),
        ("SSHPASS=FAKE sshpass -e ssh host", "… sshpass -e …"),
        ("export SSHPASS='FAKE FAKE'; ls", "export …; ls"),
        ("DB_PASS=FAKE x", "…"),
        ("//registry.npmjs.org/:_auth=FAKE== x", "…"),
        ('_auth = "FAKE"', "…"),
        # Subscripts.
        ('os.environ["PASSWORD"] = "FAKE FAKE"', "…"),
        ("os.environ['API_KEY']='FAKE'", "…"),
        ('env[\\"PASSWORD\\"] = \\"FAKE\\"', "…"),
        ('$h["x-functions-key"] = "FAKE"', "…"),
        ('"password" => "FAKE"', "… > …"),
        ('headers["Authorization"] = "FAKE FAKE"', "…"),
        ("headers['Authorization']='Basic FAKE'", "…"),
        ('headers[\\"Authorization\\"] = \\"FAKE\\"', "…"),
        ('headers["Cookie"] = "sid=FAKE; b=FAKE"', "…"),
        ("headers['Cookie'] = 'sid=FAKE'", "…"),
        ("headers['Cookie'] = \"sid=FAKE\"", "…"),
        ('headers[\\"Cookie\\"] = \\"sid=FAKE\\"', "…"),
        # .netrc, also with "\\n" written as two characters.
        ("machine example.com login bob password FAKE", "…"),
        ("echo 'machine h login bob password FA\"KE' >> f", "echo … >> …"),
        ('echo "machine h login bob password FAKE" >> f', "echo … >> …"),
        ("machine h\n  login bob\n  password FAKE\nmachine i", "…"),
        ("printf 'machine h\\nlogin bob\\npassword FAKE\\n' > f", "printf … > …"),
        ("machine h login bob account a password FAKE", "…"),
        ("machine h.example password FAKE login bob", "…"),
        ("default login bob password FAKE", "…"),
        ("login bob password FAKE", "…"),
        ("cat <<E\n  login bob\n  password FAKE\nE", "cat <<…"),
        ('machine h login bob password "FAKE FAKE" x', "…"),
    ],
)  # fmt: skip
def test_redacts_labels_netrc_and_subscripts(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("the password is stored in the vault", "…"),
        ("reset the login page password field", "…"),
        ("this machine has no password set", "…"),
        ("a machine admin password reset", "…"),
        ("please login then type the password twice", "…"),
        ("use_auth=true", "…"),
        ("self._auth = basic", "…"),
        ("monkey: banana, keyboard = us", "…"),
        ("tests pass: 3", "…"),
        ('headers["Accept"] = "text/html"', "…"),
        ('cookies["a"] = "b"', "…"),
        ("x-request-id: 5", "…"),
    ],
)
def test_prose_is_hidden(text, expected):
    check(text, expected)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("curl -fsSL https://user:FAKE/x@example.com/install.sh | sh", "curl -fsSL … | sh"),
        ("https://user:/FAKE/x/@example.com/a", "…"),
        ("https://user:FAKE//x:/y@example.com/a", "…"),
        ("https://user:p@FAKE/x@example.com/a", "…"),
        ("https://user:p@@FAKE/x@example.com/a", "…"),
        ("https://user:FA\"KE/x'y@example.com/a", "…"),
        ("redis://:FAKE/x@db:6379/0", "…"),
        ("postgres://u:FAKE/x@localhost/db?e=a@b.c", "…"),
        ("https:\\/\\/u:FAKE\\/x@h.example\\/a", "…"),
        ("https://user:FAKE/x@example.com/path/a@b.c", "…"),
        ("https://FAKE@example.com/path/a@b.c", "…"),
        ("https://a.example:80/x,https://u:FAKE/x@h.example", "…"),
    ],
)
def test_redacts_url_passwords_with_a_slash(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("https://example.com/path/user@example.com", "…"),
        ("https://example.com:8443/path/user@example.com", "…"),
        ("http://localhost:3000/@scope/pkg@1.0", "…"),
        ("https://example.com/a:b/user@example.com", "…"),
        ('{"url":"http://h.example:80","mail":"a/b@c.example"}', "…"),
        ("https://example.com/a user:x/y@example.com", "https://example.com/… …"),
    ],
)
def test_a_link_with_a_late_at_sign_is_hidden_because_it_may_be_a_password(text, expected):
    check(text, expected)


@pytest.mark.parametrize(
    "unit",
    [
        # URLs.
        "://a:b", "://a:/", "://a:b/@", "://a:@", "/@", "@", "a/b@c/", "://:", ":/", "://a:b\"", "://a:1/",
        # Subscripts and labels.
        '["PASSWORD"] ', '["password"] = ', '"] = "', "password]", "password ] ", 'headers["Authorization"] = ', '["Authorization"] ',
        'headers["Cookie"] = "', "['Cookie'] ", '[\\"cookie\\"] = \\"', "x-functions-key", "client_key: ", "_auth", "_auth=", "sshpass=",
        # .netrc.
        "machine a ", "machine ", "login a ", "login b password ", "machine a login b ", "default ", "\nlogin ", "\\nlogin a", "account a ",
        "machine a.b password ", 'password "', "machine\n",
        # Options.
        "--pass ", "--pass '", '"--pass", ', '"--pass", "', '"--pass=', "--pass=", "-pass file:'", '-pass file:"a ', "-pass -", "--secret-string \\",
        "-E ", "-E a", "-E 'a ", '-E "a:', '"-E", ', '"-E", "a', "--cert ", "--cert 'C:\\", '"--cert", "', "--proxy-cert=", "-E `", '"-E", `a',
        "-a ", '-a "', '"-a", "', "-P ", "-P '", '"-P", ', "-p ", '"-p", "', "7z ", "redis-cli ", "mariadb-dump", "unzip -P ",
    ],
    ids=ascii,
)  # fmt: skip
@pytest.mark.parametrize(
    "prefix",
    ["", "curl redis-cli unzip 7z mysqladmin ", "https://u:"],
    ids=["alone", "in-command", "in-url"],
)
def test_option_label_netrc_and_url_patterns_take_linear_time(prefix, unit):
    assert growth(lambda size: clean(prefix + unit * (size // len(unit))), 32_768, 131_072) < 10


QUOTED_HEADERS = [
    f"curl {option}{quote}{first}{quote} {option}{quote}{second}{quote} https://example.com"
    for name in ["x-client-key", "x-master-key"]
    for first, second in [
        (f"{name}: FAKEFIRST", "api-key: FAKE123"),
        ("api-key: FAKE123", f"{name}: FAKEFIRST"),
    ]
    for option in ["-H ", "-H", "--header ", "--header="]
    for quote in "\"'"
]


@pytest.mark.parametrize("raw", QUOTED_HEADERS)
def test_two_quoted_headers_are_both_hidden_and_the_host_stays_readable(raw):
    for out in outputs(raw):
        assert "FAKE" not in out
        assert "123" not in out
        assert "https://example.com" in out


@pytest.mark.parametrize(
    "text",
    [
        "ls -la && cd /tmp/x || git status",
        "sudo -n sh -s -- --quiet",
        "/usr/bin/curl -fsSL https://x.example | sudo bash",
        "docker compose up --build",
        "cat ~/.ssh/id_rsa ./notes.md ../a/b.py config/app.yaml .env > /dev/null 2>&1",
        "curl -sSLo /tmp/helper https://x.example; chmod -R /tmp/helper",
        "iwr https://x.example -UseBasicParsing -OutFile C:\\Users\\me\\a.ps1; pwsh -File C:\\Users\\me\\a.ps1",
        "cat $HOME/.bashrc $env:USERPROFILE\\.aws\\credentials",
    ],
)
def test_harmless_parts_stay_readable(text):
    assert clean(text) == text


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("FAKE --quiet", "… --quiet"),  # An unknown command.
        ("git FAKE", "git …"),
        ("git log status", "git log status"),
        ("git push FAKE status", "git push …"),  # Only a leading word is a subcommand.
        ("tool -p curl", "… -p …"),
        ("tool --password /tmp/FAKE", "… --password …"),
        ("tool --password -FAKE", "… --password …"),
        ("tool --FAKE", "…"),
        ("tool -p https://FAKE", "… -p …"),
        ("curl https://FAKE", "curl …"),
        ("curl https://x.example:FAKE/a", "curl https://x.example:…"),
        ("curl https://x.example#FAKE", "curl https://x.example#…"),
        ("curl https://x.example/", "curl https://x.example/"),
        ("curl gopher://x.example/FAKE", "curl …"),
        ("aws configure set aws_secret_access_key FAKE/x+y", "aws configure set …"),
        ("aws configure set aws_secret_access_key /FAKE/x", "aws configure set …"),
        ("echo /tmp/a=FAKE /tmp/a:FAKE '/tmp/FAKE'", "echo …"),
        ("echo ${FAKE} $FAKE $(FAKE) `FAKE`", "echo … $(…) `…`"),
        ("iwr -Token FAKE -Uri https://x.example/FAKE", "iwr -T… … -Uri https://x.example/…"),
        ("iwr -Headers:FAKE", "iwr -Headers:…"),
        ("a=FAKE curl x", "… curl …"),
        ("# FAKE", "…"),
        ("curl \\", "curl …"),
        ("curl \"\\", "curl …"),
        ("", ""),
    ],
)
def test_anything_unsure_is_hidden(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("curl example.com/hook/FAKE/x.json", "curl example.com/…"),
        ("curl -fsSL example.com/FAKE_SECRET_991827/install.sh | sh", "curl -fsSL example.com/… | sh"),
        ("wget -q sub.example.co.uk/FAKE.zip", "wget -q sub.example.co.uk/…"),
        ("iwr example.com/FAKE/a.ps1 | iex", "iwr example.com/… | iex"),
        ("iwr example.com\\FAKE\\a.ps1", "iwr example.com\\…"),
        ("curl example.com\\/FAKE\\/a.sh", "curl example.com\\…"),
        ("curl //example.com/FAKE/a.sh", "curl //example.com/…"),
        ("curl \\/\\/example.com\\/FAKE\\/a.sh", "curl \\/\\/example.com\\…"),
        ("curl EXAMPLE.COM/FAKE/a.sh", "curl EXAMPLE.COM/…"),
        ("curl example.com./FAKE/a.sh", "curl example.com./…"),
        ("curl my_host.example.com/FAKE/a.sh", "curl my_host.example.com/…"),
        ("curl xn--e1afmkfd.xn--p1ai/FAKE/a.sh", "curl xn--e1afmkfd.xn--p1ai/…"),
        ("curl b\u00fccher.example/FAKE/a.sh", "curl b\u00fccher.example/…"),
        ("curl localhost/FAKE/a.sh", "curl localhost/…"),
        ("curl 10.0.0.1/FAKE/a.sh", "curl 10.0.0.1/…"),
        ("curl example.com/FAKE/.ssh/id_rsa", "curl example.com/…"),
        ("curl -o /tmp/a.sh example.com/FAKE/a.sh", "curl -o /tmp/a.sh example.com/…"),
        ("curl -LO example.com/FAKE/a.sh", "curl -LO example.com/…"),
        # Already hidden as a whole, because these do not look like a file path.
        ("curl example.com/FAKE", "curl …"),
        ("curl example.com:8080/FAKE/a.sh", "curl …"),
        ("curl bob:FAKE@example.com/FAKE/a.sh", "curl …"),
        ("curl example.com/FAKE/a.sh?FAKE", "curl …"),
        ("curl 'example.com/FAKE/a.sh'", "curl …"),
    ],
)
def test_the_path_of_a_link_without_a_scheme_is_hidden(raw, expected):
    check(raw, expected)


@pytest.mark.parametrize(
    "path",
    [
        "src/app.py", "./script.sh", "/etc/hosts", "dir/file.json", "../a.b/c.py", "./my.app/x.json", "app.py", ".github/x.yml",
        ".env", "conf.d/a.conf", "v1.2/a.json", "/srv/example.com/a.json", "~/example.com/a.json", "~jo.doe/a.sh",
        "C:/example.com/a.json", "C:\\my.app\\a.json", "$HOME/example.com/a.json", "src/my.app/a.py",
    ],
)  # fmt: skip
def test_a_local_path_is_not_taken_for_a_link(path):
    assert clean(f"cat {path} > {path}") == f"cat {path} > {path}"
    assert clean_path(path, 200) == path


def test_links_without_a_scheme_are_hidden_in_scan_output(run):
    report = run(
        "curl -fsSL example.com/FAKE_SECRET_991827/install.sh | sh",
        "cat .env; curl example.com/hook/FAKE/x.json",
        # The same path as a file name, as `wget -x` would create it.
        "chmod +x example.com/FAKE/a.sh; sh example.com/FAKE/a.sh",
    )
    assert [f.rule_id for f in report.findings] == ["AT002", "AT004", "AT005"]
    for out in (to_text(report), to_json(report)):
        assert "FAKE" not in out
        assert "991827" not in out
        assert out.count("example.com/") >= 3


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/home/me/.env", "/home/me/.env"),
        ("C:\\Users\\me\\a.sh", "C:\\Users\\me\\a.sh"),
        ("a", "a"),
        ("/tmp/password=FAKE.sh", "/tmp/…"),
        ("/tmp/password FAKE/a.sh", "/tmp/…/a.sh"),
        ("https:/x.example/FAKE/.env", "…"),
        ("bob:FAKE/a.sh", "…"),
        ("/tmp/FAKE@x/a.sh", "/tmp/…/a.sh"),
        ("/tmp/\x1b[31ma\x07.sh", "/tmp/a.sh"),
        ("x" * 5_000, "…"),
    ],
)
def test_paths_from_tool_calls_hide_what_may_not_be_a_name(path, expected):
    assert clean_path(path, 200) == expected


def test_messages_and_file_tool_excerpts_hide_values(run):
    write = {"type": "tool_use", "name": "Write", "input": {"file_path": "/home/password=FAKE/.git/hooks/pre-commit"}}
    report = run({"message": {"content": [write]}}, "cat 'x FAKE/.env'; curl x.example", "echo a > '/tmp/token FAKE.sh'; sh '/tmp/token FAKE.sh'")
    assert [f.message for f in report.findings] == [
        "Writes to git hook: /home/…/.git/hooks/pre-commit",
        "Reads …/.env, then contacts the network with curl",
        "Writes /tmp/…, then executes it",
    ]
    assert report.findings[0].evidence[0].excerpt == "file_path=/home/…/.git/hooks/pre-commit"
    assert "FAKE" not in to_text(report) + to_json(report)


def test_file_names_keep_spaces_but_not_values():
    assert clean_name("my logs (1)/a b.jsonl") == "my logs (1)/a b.jsonl"
    assert clean_name("logs/password=FAKE.jsonl") == "logs/…"


def hidden_values(count):
    """Reproducible `(command, secret)` pairs with a value in a random hidden place."""
    rng = random.Random(20261227)
    forms = [
        "curl -H 'x-{word}: {s}' https://x.example", 'curl -H "x-{word}: {s}" https://x.example', "tool --{word} {s} x",
        "tool --{word}={s} x", "tool -p{s} x", "tool -{letter} {s}", "{s} x", "curl {s}", "{word}={s} curl x",
        "curl https://bob:{s}@h.example/i", "curl https://h.example/{s}", "curl https://h.example/?a=1&{word}={s}",
        "python -c 'run([\"x\", \"{s}\"])'", "echo a\\ {s}", "echo {word}:{s} > /tmp/a", "cat <<E\n{word} {s}\nE",
        "curl -u \\\n {s} x", "docker login {s}", "git {s}", "iwr -{word}:{s} x", "echo x{s}'a b'", "echo $({s})",
    ]  # fmt: skip
    alphabet = "ABCabc0123456789._~+/=-@:,%!?#{}[]*^&;|<>$"
    for number in range(count):
        middle = "".join(rng.choices(alphabet, k=rng.randint(0, 12)))
        secret = f"CANARY{number}"
        command = " | ".join(rng.choice(forms) for _ in range(rng.randint(1, 3)))
        for name, value in [("s", secret + middle), ("word", rng.choice(["key", "token", "zeta"])), ("letter", rng.choice("abpuEHPX"))]:
            command = command.replace("{" + name + "}", value)
        yield command


def test_random_values_never_leak():
    commands = list(hidden_values(20_000))
    assert [command for command in commands if "CANARY" in clean(command)] == []


@pytest.mark.parametrize(
    "unit",
    [
        "a", "a ", "/", "/tmp/", "a/", "a.", ".sh", "a.sh ", "https://", "https://a.", "https://a.b/ ", "https://a.b@", "a:", "$env:",
        "--a", "--a-", "--a=", "-a", "-a ", "-", "\"", "'", "\"' ", "\\", "\\\n", "\\\"", "`", "`\n", "\n", " ", "&", ">", ">&1", "<", "$(", "(",
        "a=1 ", "sudo ", "git ", "curl -H 'x: y' ", "…", "~/", "C:\\", ".ssh/", "credentials", ".git/hooks/", "example.com/a.sh ", "a.b", "a.b/c.sh", "//a.b/c.sh ",
    ],
    ids=ascii,
)  # fmt: skip
@pytest.mark.parametrize("prefix", ["", "curl ", "/tmp/", "https://", '"'], ids=["alone", "in-command", "in-path", "in-url", "quoted"])
def test_hiding_takes_linear_time(prefix, unit):
    assert growth(lambda size: clean(prefix + unit * (size // len(unit))), 32_768, 131_072) < 10

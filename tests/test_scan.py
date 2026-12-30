import sys, tempfile, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from scan import scan

def run(content, name="app.py"):
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / name).write_text(content)
        return scan(d)

def test_clean():
    assert run("print('hello, stay safe online')\n") == []

def test_otp_ask():
    assert any("otp-ask" in f for f in run("# please send your OTP code to verify\n"))

def test_apk_link():
    assert any("apk-link" in f for f in run("download https://evil.example/app.apk now\n", "README.md"))

def test_private_key():
    assert any("private-key" in f for f in run("-----BEGIN PRIVATE KEY-----\n", "key.txt"))

def test_guaranteed_profit():
    assert any("guaranteed-profit" in f for f in run("dijamin untung besar setiap hari\n", "promo.md"))

if __name__ == "__main__":
    for fn in [test_clean, test_otp_ask, test_apk_link, test_private_key, test_guaranteed_profit]:
        fn(); print("PASS", fn.__name__)
    print("5/5 PASS")

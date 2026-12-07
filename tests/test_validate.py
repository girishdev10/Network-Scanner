import sys, pathlib, pytest
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from validate import parse, Bad

def test_basic():
    f, t, _ = parse("nmap -sS -sV -p 1-1000 192.168.1.1")
    assert f == ["-sS", "-sV", "-p", "1-1000"] and t == ["192.168.1.1"]
def test_timing_and_probe_flags():
    assert parse("-T4 -PS80,443 -PO1 -sn 10.0.0.0/24")[0][:3] == ["-T4", "-PS80,443", "-PO1"]
@pytest.mark.parametrize("bad", ["-sS 1.1.1.1; rm -rf /", "-oN /etc/x 1.1.1.1", "--script-args x 1.1.1.1",
                                 "-p 80$(id) 1.1.1.1", "-sS", "-iL"])
def test_rejects(bad):
    with pytest.raises(Bad): parse(bad)
def test_lab_requires_ack():
    with pytest.raises(Bad): parse("-f 10.0.0.1")
    assert parse("-f -D RND:5 10.0.0.1", ack=True)[2] == {"-f", "-D"}
def test_mtu_multiple_of_8():
    with pytest.raises(Bad): parse("--mtu 10 10.0.0.1", ack=True)
    parse("--mtu 16 10.0.0.1", ack=True)
def test_script_needs_confirm():
    with pytest.raises(Bad): parse("--script vuln 10.0.0.1")
    parse("--script vuln 10.0.0.1", confirm=True)

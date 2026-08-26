import copy, pytest
from app.crypto.protocol import create_envelope, open_envelope
@pytest.mark.parametrize("mode", ["classical", "post_quantum", "hybrid"])
def test_round_trip_modes(mode):
    data = bytes(range(256)) * 8
    package, receiver = create_envelope(data, "binary.bin", mode)
    assert open_envelope(package, receiver) == data
@pytest.mark.parametrize("part", ["ciphertext", "signature"])
def test_tamper_rejected(part):
    package, receiver = create_envelope(b"secret", "a.txt", "hybrid"); package[part] = package[part][:-2] + "AA"
    with pytest.raises(ValueError): open_envelope(package, receiver)
def test_metadata_tamper_rejected():
    package, receiver = create_envelope(b"secret", "a.txt", "post_quantum"); package["metadata"]["filename"] = "evil.txt"
    with pytest.raises(ValueError): open_envelope(package, receiver)

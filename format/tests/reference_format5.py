import argparse
import hashlib
import hmac
import json
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DESTINATION = ROOT / "tests" / "golden" / "v5"
SPECIFICATION_SHA256 = "da35162ee02da9b744399c164730fab7cb59d10bce4cb3f9941a75efef1603bc"
PURPOSES = (1, 2, 3, 4, 6, 7, 8, 9, 10)
PASSWORD = b"Nito-golden-password"
CREATOR = b"Nito-golden-v5"
CREATED = 1794700800
BLOCK = 65536

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate metadata field: {key}")
        result[key] = value
    return result

def metadata(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)

def checksum(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Invalid specification or fixture checksum.")
    return value

def validate_specification(root):
    release = metadata(root / "RELEASE-ID.json")
    specification = release["file_format"]
    if (specification["specification"] != "FILE-FORMAT.txt"
            or specification["frozen_fixtures"] != "tests/golden/v5"
            or specification["written_version"] != 5
            or 5 not in specification["retained_read_versions"]):
        raise ValueError("Invalid version-5 specification metadata.")
    actual = hashlib.sha256((root / "FILE-FORMAT.txt").read_bytes()).hexdigest()
    if actual != checksum(specification["specification_sha256"]):
        raise ValueError("FILE-FORMAT.txt differs from RELEASE-ID.json specification_sha256.")
    if checksum(specification["fixture_generation_specification_sha256"]) != SPECIFICATION_SHA256:
        raise ValueError("Frozen fixture-generation specification identity changed.")
    directory = root / "tests/golden/v5"
    inventory = directory / "SHA256.json"
    if hashlib.sha256(inventory.read_bytes()).hexdigest() != checksum(specification["fixture_sha256_manifest"]):
        raise ValueError("Frozen fixture checksum manifest changed.")
    records = metadata(inventory)
    if not isinstance(records, dict) or not records or "fixtures.json" not in records:
        raise ValueError("Invalid frozen fixture inventory.")
    for name, digest in records.items():
        if not name or name in (".", "..", "SHA256.json") or any(value in name for value in ("/", "\\", ":", "\x00", "\r", "\n")):
            raise ValueError("Invalid frozen fixture filename.")
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != checksum(digest):
            raise ValueError(f"Frozen fixture changed: {name}")
    fixtures = metadata(directory / "fixtures.json")
    if (fixtures["format"] != 5 or fixtures["encoder"] != "tests/reference_format5.py"
            or checksum(fixtures["specification_sha256"]) != SPECIFICATION_SHA256):
        raise ValueError("Frozen fixture provenance changed.")
    print(f"NITOENC5 specification: {actual}; {len(records) + 1} frozen files verified")

def load_cryptography(required=False):
    global AESGCM, Argon2id
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError as error:
        if not error.name or not error.name.startswith("cryptography") or required:
            raise
        print("SKIP NITOENC5 independent encoder: optional Python cryptography AESGCM/Argon2id support is unavailable.")
        return False
    return True

def u16(value):
    return struct.pack(">H", value)

def u32(value):
    return struct.pack(">I", value)

def u64(value):
    return struct.pack(">Q", value)

def sha3(value):
    return hashlib.sha3_256(value).digest()

def mac(key, value):
    return hmac.digest(key, value, "sha256")

def hkdf(secret, salt, info):
    return mac(mac(salt, secret), info + b"\x01")

def argon(secret, salt):
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=131072).derive(secret)

def material(purpose, label, size):
    return hashlib.shake_256(f"Nito independent v5 fixture {purpose}/{label}".encode("ascii")).digest(size)

def multiply(left, right):
    result = 0
    while right:
        if right & 1:
            result ^= left
        right >>= 1
        left <<= 1
        if left & 256:
            left ^= 0x11D
    return result

TABLE = tuple(bytes(multiply(a, b) for b in range(256)) for a in range(256))

def power(value, exponent):
    result = 1
    for _ in range(exponent):
        result = multiply(result, value)
    return result

def inverse(matrix):
    size = len(matrix)
    augmented = [list(row) + [int(i == j) for j in range(size)] for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = next(row for row in range(column, size) if augmented[row][column])
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        factor = power(augmented[column][column], 254)
        augmented[column] = [multiply(value, factor) for value in augmented[column]]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column]
            augmented[row] = [value ^ multiply(factor, source) for value, source in zip(augmented[row], augmented[column])]
    return [row[size:] for row in augmented]

def matrix_product(left, right):
    result = []
    for row in left:
        values = []
        for column in range(len(right[0])):
            value = 0
            for index in range(len(right)):
                value ^= multiply(row[index], right[index][column])
            values.append(value)
        result.append(values)
    return result

def parity(symbols, count):
    size = len(symbols)
    width = max(map(len, symbols))
    vandermonde = [[power(row, column) for column in range(size)] for row in range(size + count)]
    generator = matrix_product(vandermonde, inverse(vandermonde[:size]))
    assert generator[:size] == [[int(row == column) for column in range(size)] for row in range(size)]
    padded = [symbol.ljust(width, b"\x00") for symbol in symbols]
    result = []
    for row in generator[size:]:
        value = 0
        for coefficient, symbol in zip(row, padded):
            value ^= int.from_bytes(symbol.translate(TABLE[coefficient]), "little")
        result.append(value.to_bytes(width, "little"))
    return result

def wrap_bootstrap(purpose, vault, key):
    label = b"Golden password"
    method_id = material(purpose, "method-id", 32)
    salt = material(purpose, "wrap-salt", 32)
    nonce = material(purpose, "wrap-nonce", 12)
    method = bytearray(168)
    method[0:4] = u32(168 + len(label))
    method[4:6] = u16(1)
    method[8:40] = method_id
    method[40:42] = u16(len(label))
    method[56:76] = u32(131072) + u32(3) + u32(4) + u32(1) + u32(0x13)
    method[76:108] = salt
    method[108:120] = nonce
    wrapping_key = hkdf(argon(PASSWORD, salt), salt, b"Nito/v5/wrap\x00" + vault + method_id + u16(1))
    aad = b"Nito/v5/wrapped-key\x00" + vault + method[:120] + label
    method[120:168] = AESGCM(wrapping_key).encrypt(nonce, key, aad)
    prefix = bytearray(64)
    prefix[0:8] = b"NITOACC5"
    prefix[8:16] = u16(5) + u16(1) + u32(64 + len(method) + len(label))
    prefix[16:48] = vault
    return bytes(prefix + method + label)

def bootstrap_slots(bootstrap, file_id):
    if not bootstrap:
        return b""
    symbols = [bootstrap[index:index + 1024] for index in range(0, len(bootstrap), 1024)]
    stripes = (len(symbols) + 19) // 20
    encoded = bytearray()
    for index, symbol in enumerate(symbols):
        group, position = index % stripes, index // stripes
        data = symbols[group::stripes]
        count = (2 * len(data) + 4) // 5
        extras = parity(data, count)
        def slot(number, value):
            context = b"Nito/v5/bootstrap\x00" + file_id + u32(group) + u32(number) + u32(len(value))
            return value + sha3(context + value)
        encoded += slot(position, symbol)
        before, after = position * count // len(data), (position + 1) * count // len(data)
        if after > before:
            encoded += slot(len(data) + after - 1, extras[after - 1])
    return bytes(encoded)

def root_frame(descriptor):
    symbols = [descriptor[offset:offset + 128] for offset in range(0, 1024, 128)]
    symbols += parity(symbols, 4)
    frame = bytearray(2048)
    frame[0:12] = b"NITOENC5" + u16(5) + u16(2048)
    for index, symbol in enumerate(symbols):
        offset = 32 + index * 160
        frame[offset:offset + 160] = symbol + sha3(b"Nito/v5/root-shard\x00" + u16(index) + symbol)
    return bytes(frame)

def payloads(purpose):
    if purpose == 1:
        return [(1, bytes(range(256)) * 5120), (2, b"golden settings\x00" * 13), (8, b"golden trusted server")]
    if purpose == 2:
        return [(3, b"golden SSH key\x00opaque codec payload")]
    if purpose == 3:
        return [(4, b"golden root certificate"), (4, b"golden leaf certificate")]
    if purpose in (4, 6, 7):
        return [(11, material(purpose, "secret-record", 32))]
    if purpose == 8:
        return [(5, b"golden public contact key"), (6, b"golden contacts")]
    if purpose == 9:
        return [(1, bytes(range(256)) * 513), (2, b"golden local settings"), (9, b"golden application field\x00")]
    return [(10, b"golden editor draft\nsecond line\n")]

def encode(purpose):
    mode = 2 if purpose in (9, 10) else 1
    salt = material(purpose, "salt", 32)
    nonce = material(purpose, "base-nonce", 12)
    file_id = material(purpose, "file-id", 32)
    descriptor_nonce = material(purpose, "descriptor-nonce", 12)
    revision = material(purpose, "revision", 32)
    vault = material(purpose, "vault-id", 32) if mode == 2 else bytes(32)
    secret = material(purpose, "vault-key", 32) if mode == 2 else PASSWORD
    bootstrap = wrap_bootstrap(purpose, vault, secret) if mode == 2 else b""
    records = []
    offset = 0
    manifest_items = bytearray()
    for index, (kind, payload) in enumerate(payloads(purpose)):
        identity = f"golden-{kind}-{index}".encode("ascii")
        name = f"Golden record {index + 1}".encode("ascii")
        digest = sha3(payload)
        header_size = 128 + len(identity) + len(name)
        total = header_size + len(payload)
        item = (u16(kind) + u16(0) + u32(len(identity)) + u32(len(name)) + u32(header_size)
                + u64(offset) + u64(total) + u64(len(payload)) + revision + digest + identity + name)
        manifest_items += item
        records.append({"type": kind, "id": identity, "name": name, "data": payload, "digest": digest, "offset": offset})
        offset += total
    record_size = offset
    manifest_size = 64 + len(manifest_items)
    manifest = (b"NITOTOC5" + u16(5) + u16(0) + u32(len(records)) + u64(manifest_size)
                + sha3(manifest_items) + bytes(8) + manifest_items)
    decoded_size = 3 * manifest_size + record_size
    count = (decoded_size + BLOCK - 1) // BLOCK
    stripes = (count + 19) // 20
    cipher_sizes = [min(BLOCK, decoded_size - index * BLOCK) + 16 for index in range(count)]
    groups = []
    for group in range(stripes):
        sizes = cipher_sizes[group::stripes]
        group_count = len(sizes)
        extras = (2 * group_count + 4) // 5
        groups.append((group_count, extras, max(sizes)))
    region_a = sum(cipher_sizes) + sum(((extras + 1) // 2) * (width + 64) for _, extras, width in groups)
    region_b = sum(cipher_sizes) + sum((extras // 2) * (width + 64) for _, extras, width in groups)
    encoded_bootstrap = bootstrap_slots(bootstrap, file_id)
    root_b = 2048 + len(encoded_bootstrap) + region_a
    root_c = root_b + 2048 + len(encoded_bootstrap) + region_b
    file_size = root_c + 2048 + len(encoded_bootstrap)
    descriptor = bytearray(1024)
    descriptor[0:20] = b"NITODC05" + u16(5) + bytes((purpose, mode)) + u32(BLOCK) + u32(count)
    descriptor[24:40] = u64(decoded_size) + u32(len(bootstrap)) + u32(stripes)
    descriptor[72:80] = u64(file_size)
    descriptor[88:120], descriptor[120:132], descriptor[132:164], descriptor[164:196] = salt, nonce, file_id, vault
    if mode == 1:
        descriptor[228:248] = u32(131072) + u32(3) + u32(4) + u32(1) + u32(0x13)
    descriptor[248:250] = u16(len(CREATOR))
    descriptor[250:250 + len(CREATOR)] = CREATOR
    descriptor[282:314] = sha3(bootstrap)
    descriptor[346:368] = u16(20) + u16(8) + u16(8) + u16(4) + u16(128) + u32(65552) + u32(65616) + u32(2048)
    descriptor[368:416] = (u64(region_a) + u64(region_b) + u64(len(encoded_bootstrap))
                           + u64(root_b) + u64(root_c) + u64(2048 + len(encoded_bootstrap)))
    descriptor[416:428] = descriptor_nonce
    master = secret if mode == 2 else argon(secret, salt)
    keys = {name: hkdf(master, salt, b"Nito/v5/" + name.encode("ascii") + b"\x00" + u16(5) + bytes((mode, purpose)) + file_id)
            for name in ("header", "block", "parity", "record", "manifest", "descriptor")}
    manifest_mac = mac(keys["manifest"], b"Nito/v5/manifest\x00" + file_id + bytes((mode, purpose)) + manifest)
    private = bytearray(484)
    private[0:28] = b"NITOSEC5" + u64(CREATED) + u32(len(records)) + u32(len(records)) + u32(manifest_size)
    private[32:56] = u64(0) + u64(manifest_size + record_size // 2) + u64(2 * manifest_size + record_size)
    private[56:88], private[88:120] = revision, manifest_mac
    private[120:128] = u64(sum(len(record["data"]) for record in records))
    aad = b"Nito/v5/descriptor\x00" + descriptor[:416] + descriptor[992:]
    descriptor[428:928] = AESGCM(keys["descriptor"]).encrypt(descriptor_nonce, bytes(private), aad)
    descriptor[928:960] = sha3(descriptor[:928])
    root_context = descriptor[:960] + descriptor[992:]
    descriptor[960:992] = mac(keys["header"], root_context)
    root_hash = sha3(root_context)
    record_stream = bytearray()
    for record in records:
        prefix = (b"NITOREC5" + u16(record["type"]) + u16(0) + u32(len(record["id"])) + u32(len(record["name"]))
                  + bytes(4) + u64(len(record["data"])) + revision + record["digest"])
        tag = mac(keys["record"], b"Nito/v5/record\x00" + root_hash + u64(record["offset"]) + prefix + record["id"] + record["name"])
        record_stream += prefix + tag + record["id"] + record["name"] + record["data"]
    halfway = len(record_stream) // 2
    decoded = manifest + record_stream[:halfway] + manifest + record_stream[halfway:] + manifest
    assert len(decoded) == decoded_size
    blocks = []
    for index in range(count):
        plain = bytes(decoded[index * BLOCK:(index + 1) * BLOCK])
        block_nonce = bytes(a ^ b for a, b in zip(nonce, bytes(4) + u64(index)))
        aad = (b"Nito/v5/block\x00" + u16(5) + bytes((mode, purpose)) + root_hash + file_id + revision
               + u32(index) + u32(count) + u32(len(plain)) + bytes((index == count - 1,)))
        blocks.append(AESGCM(keys["block"]).encrypt(block_nonce, plain, aad))
    extras = [parity(blocks[group::stripes], groups[group][1]) for group in range(stripes)]
    def parity_slot(group, number):
        value = extras[group][number]
        context = b"Nito/v5/parity\x00" + root_hash + u32(group) + u32(number) + u32(len(value))
        checksum = sha3(context + value)
        return value + checksum + mac(keys["parity"], context + checksum)
    regions = []
    positions = []
    for reverse in (False, True):
        region = bytearray()
        mapping = {}
        for index in (range(count - 1, -1, -1) if reverse else range(count)):
            mapping[index] = len(region)
            region += blocks[index]
            group, position = index % stripes, index // stripes
            group_count, total_extras, _ = groups[group]
            portion = total_extras // 2 if reverse else (total_extras + 1) // 2
            before, after = position * portion // group_count, (position + 1) * portion // group_count
            if after > before:
                number = ((total_extras + 1) // 2 if reverse else 0) + after - 1
                region += parity_slot(group, number)
        regions.append(bytes(region))
        positions.append(mapping)
    assert tuple(map(len, regions)) == (region_a, region_b)
    frame = root_frame(bytes(descriptor))
    archive = frame + encoded_bootstrap + regions[0] + frame + encoded_bootstrap + regions[1] + frame + encoded_bootstrap
    assert len(archive) == file_size
    damaged = bytearray(archive)
    damaged[32 + 17] ^= 0x80
    damaged[2048 + len(encoded_bootstrap) + positions[0][0] + 7] ^= 0x01
    damaged[root_b + 2048 + len(encoded_bootstrap) + positions[1][0] + 7] ^= 0x01
    if bootstrap:
        damaged[2048 + 9] ^= 0x20
    return archive, bytes(damaged), {
        "purpose": purpose, "mode": mode, "creator": CREATOR.decode("ascii"), "created": CREATED,
        "password": PASSWORD.decode("ascii") if mode == 1 else None, "secret_hex": secret.hex(),
        "salt_hex": salt.hex(), "base_nonce_hex": nonce.hex(), "file_id_hex": file_id.hex(),
        "descriptor_nonce_hex": descriptor_nonce.hex(), "revision_hex": revision.hex(), "vault_id_hex": vault.hex(),
        "bootstrap_hex": bootstrap.hex(), "entropy_hex": (salt + nonce + file_id + descriptor_nonce).hex(),
        "decoded_size": decoded_size, "blocks": count, "stripes": stripes,
        "records": [{"type": record["type"], "id": record["id"].decode("ascii"), "name": record["name"].decode("ascii"),
                     "file": f"purpose-{purpose}-record-{index}.bin", "sha3_256": record["digest"].hex(), "size": len(record["data"])}
                    for index, record in enumerate(records)],
    }

def artifacts():
    assert multiply(3, 7) == 9
    assert parity([bytes((1, 2)), bytes((3, 4))], 1) == [bytes((5, 14))]
    output = {}
    fixtures = []
    for purpose in PURPOSES:
        archive, damaged, metadata = encode(purpose)
        normal_name, damaged_name = f"purpose-{purpose}.nito", f"purpose-{purpose}-damaged.nito"
        output[normal_name], output[damaged_name] = archive, damaged
        metadata.update({"file": normal_name, "damaged_file": damaged_name, "sha256": hashlib.sha256(archive).hexdigest(),
                         "damaged_sha256": hashlib.sha256(damaged).hexdigest()})
        for record, (_, payload) in zip(metadata["records"], payloads(purpose)):
            output[record["file"]] = payload
        fixtures.append(metadata)
    manifest = {"format": 5, "specification_sha256": SPECIFICATION_SHA256,
                "encoder": "tests/reference_format5.py", "fixtures": fixtures}
    output["fixtures.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    checksums = {name: hashlib.sha256(data).hexdigest() for name, data in output.items()}
    output["SHA256.json"] = (json.dumps(checksums, indent=2, sort_keys=True) + "\n").encode("ascii")
    return output

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--create", action="store_true")
    parser.add_argument("--specification-only", action="store_true")
    parser.add_argument("--require-cryptography", action="store_true")
    arguments = parser.parse_args(argv)
    validate_specification(ROOT)
    if arguments.specification_only:
        return 0
    if arguments.create and DESTINATION.exists():
        raise ValueError("Refusing to replace frozen version-5 fixtures.")
    if not load_cryptography(arguments.require_cryptography):
        return 0
    output = artifacts()
    if arguments.create:
        DESTINATION.mkdir(parents=True)
        for name, data in output.items():
            with (DESTINATION / name).open("xb") as target:
                target.write(data)
    else:
        for name, data in output.items():
            if (DESTINATION / name).read_bytes() != data:
                raise SystemExit(f"Frozen fixture differs: {name}")
    print(f"NITOENC5 independent fixtures: {len(PURPOSES)} purposes, {len(output)} immutable files verified")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, ImportError) as error:
        print(f"NITOENC5 reference check failed: {error}", file=sys.stderr)
        raise SystemExit(1)

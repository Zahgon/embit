import hmac
import hashlib
from .bip39 import mnemonic_from_bytes, mnemonic_to_bytes
from .misc import secure_randint
from .wordlists.slip39 import SLIP39_WORDS


# functions for SLIP39 checksum
def rs1024_polymod(values):
    GEN = [
        0xE0E040,
        0x1C1C080,
        0x3838100,
        0x7070200,
        0xE0E0009,
        0x1C0C2412,
        0x38086C24,
        0x3090FC48,
        0x21B1F890,
        0x3F3F120,
    ]
    chk = 1
    for v in values:
        b = chk >> 20
        chk = (chk & 0xFFFFF) << 10 ^ v
        for i in range(10):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def rs1024_verify_checksum(cs, data):
    return rs1024_polymod([x for x in cs] + data) == 1


def rs1024_create_checksum(cs, data):
    pass


# function for encryption/decryption
def _crypt(payload, id, exponent, passphrase, indices):
    pass


class Share:
    def __init__(
        self,
        share_bit_length,
        id,
        exponent,
        group_index,
        group_threshold,
        group_count,
        member_index,
        member_threshold,
        value,
    ):
        self.share_bit_length = share_bit_length
        self.id = id
        self.exponent = exponent
        self.group_index = group_index
        if group_index < 0 or group_index > 15:
            raise ValueError("Group index should be between 0 and 15 inclusive")
        self.group_threshold = group_threshold
        if group_threshold < 1 or group_threshold > group_count:
            raise ValueError(
                "Group threshold should be between 1 and %d inclusive" % group_count
            )
        self.group_count = group_count
        if group_count < 1 or group_count > 16:
            raise ValueError("Group count should be between 1 and 16 inclusive")
        self.member_index = member_index
        if member_index < 0 or member_index > 15:
            raise ValueError("Member index should be between 0 and 15 inclusive")
        self.member_threshold = member_threshold
        if member_threshold < 1 or member_threshold > 16:
            raise ValueError("Member threshold should be between 1 and 16 inclusive")
        self.value = value
        self.bytes = value.to_bytes(share_bit_length // 8, "big")

    @classmethod
    def parse(cls, mnemonic):
        # convert mnemonic into bits
        words = mnemonic.split()
        indices = [SLIP39_WORDS.index(word) for word in words]
        if not rs1024_verify_checksum(b"shamir", indices):
            raise ValueError("Invalid Checksum")
        id = (indices[0] << 5) | (indices[1] >> 5)
        exponent = indices[1] & 31
        group_index = indices[2] >> 6
        group_threshold = ((indices[2] >> 2) & 15) + 1
        group_count = (((indices[2] & 3) << 2) | (indices[3] >> 8)) + 1
        member_index = (indices[3] >> 4) & 15
        member_threshold = (indices[3] & 15) + 1
        value = 0
        for index in indices[4:-3]:
            value = (value << 10) | index
        share_bit_length = (len(indices) - 7) * 10 // 16 * 16
        if value >> share_bit_length != 0:
            raise SyntaxError("Share not 0-padded properly")
        if share_bit_length < 128:
            raise ValueError("not enough bits")
        return cls(
            share_bit_length,
            id,
            exponent,
            group_index,
            group_threshold,
            group_count,
            member_index,
            member_threshold,
            value,
        )

    def mnemonic(self):
        pass


class ShareSet:
    exp = bytearray(255)
    log2 = bytearray(256)

    @classmethod
    def _load(cls):
        """Pre-computes the exponent/log for LaGrange calculation"""
        cur = 1
        for i in range(255):
            cls.exp[i] = cur
            cls.log2[cur] = i
            cur = (cur << 1) ^ cur
            if cur > 255:
                cur ^= 0x11B

    def __init__(self, shares):
        self.shares = shares
        if len(shares) > 1:
            # check that the identifiers are the same
            ids = {s.id for s in shares}
            if len(ids) != 1:
                raise TypeError("Shares are from different secrets")
            # check that the exponents are the same
            exponents = {s.exponent for s in shares}
            if len(exponents) != 1:
                raise TypeError("Shares should have the same exponent")
            # check that the k-of-n is the same
            k = {s.group_threshold for s in shares}
            if len(k) != 1:
                raise ValueError("K of K-of-N should be the same")
            n = {s.group_count for s in shares}
            if len(n) != 1:
                raise ValueError("N of K-of-N should be the same")
            if k.pop() > n.pop():
                raise ValueError("K > N in K-of-N")
            # check that the share lengths are the same
            lengths = {s.share_bit_length for s in shares}
            if len(lengths) != 1:
                raise ValueError("all shares should have the same length")
            # check that the x coordinates are unique
            xs = {(s.group_index, s.member_index) for s in shares}
            if len(xs) != len(shares):
                raise ValueError("Share indices should be unique")
        self.id = shares[0].id
        self.salt = b"shamir" + self.id.to_bytes(2, "big")
        self.exponent = shares[0].exponent
        self.group_threshold = shares[0].group_threshold
        self.group_count = shares[0].group_count
        self.share_bit_length = shares[0].share_bit_length

    def decrypt(self, secret, passphrase=b""):
        # decryption does the reverse of encryption
        pass

    @classmethod
    def encrypt(cls, payload, id, exponent, passphrase=b""):
        # encryption goes from 0 to 3 in bytes
        pass

    @classmethod
    def interpolate(cls, x, share_data):
        """Gets the y value at a particular x"""
        pass

    @classmethod
    def digest(cls, r, shared_secret):
        return hmac.new(r, shared_secret, "sha256").digest()[:4]

    @classmethod
    def recover_secret(cls, share_data):
        """return a shared secret from a list of shares"""
        pass

    def recover(self, passphrase=b""):
        """recover a shared secret from the current group of shares"""
        pass

    @classmethod
    def split_secret(cls, secret, k, n, randint=secure_randint):
        """Split secret into k-of-n shares"""
        pass

    @classmethod
    def generate_shares(
        cls, mnemonic, k, n, passphrase=b"", exponent=0, randint=secure_randint
    ):
        """Takes a BIP39 mnemonic along with k, n, passphrase and exponent.
        Returns a list of SLIP39 mnemonics, any k of of which, along with the passphrase, recover the secret
        """
        pass

    @classmethod
    def recover_mnemonic(cls, share_mnemonics, passphrase=b""):
        """Recovers the BIP39 mnemonic from a bunch of SLIP39 mnemonics"""
        pass


ShareSet._load()

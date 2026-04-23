from . import bip32, bip39, ec
from .bip32 import HARDENED_INDEX
import hmac

BIP85_MAGIC = b"bip-entropy-from-k"


class LANGUAGES:
    """
    Tuples: (bip85 derivation index, wordlist).
    """

    ENGLISH = (0, bip39.WORDLIST)


def derive_entropy(root, app_index, path):
    """
    Derive app-specific bip85 entropy using path m/83696968'/app_index'/...path'
    """
    pass


def derive_mnemonic(root, num_words=12, index=0, language=LANGUAGES.ENGLISH):
    """Derive a new mnemonic with num_words using language (code, wordlist)"""
    pass


def derive_wif(root, index=0):
    """Derive ec.PrivateKey"""
    pass


def derive_xprv(root, index=0):
    """Derive bip32.HDKey"""
    pass


def derive_hex(root, num_bytes=32, index=0):
    """Derive raw entropy from 16 to 64 bytes long"""
    pass

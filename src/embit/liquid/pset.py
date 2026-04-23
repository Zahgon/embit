import sys

if sys.implementation.name == "micropython":
    import secp256k1
else:
    from ..util import secp256k1

from .. import compact, hashes
from ..psbt import *
from collections import OrderedDict
from io import BytesIO
from .transaction import (
    LTransaction,
    LTransactionOutput,
    LTransactionInput,
    TxOutWitness,
    TxInWitness,
    AssetIssuance,
    Proof,
    RangeProof,
    LSIGHASH,
    unblind,
)
from . import slip77
import hashlib, gc


class LInputScope(InputScope):
    TX_CLS = LTransaction
    TXOUT_CLS = LTransactionOutput

    def __init__(self, unknown: dict = {}, **kwargs):
        # liquid-specific fields:
        self.value = None
        self.value_blinding_factor = None
        self.asset = None
        self.asset_blinding_factor = None
        self.range_proof = None
        # issuance stuff
        self.issue_value = None
        self.issue_commitment = None
        self.issue_rangeproof = None
        self.issue_proof = None  # Explicit value proof
        self.issue_nonce = None
        self.issue_entropy = None
        # reissuance token stuff
        self.token_value = None
        self.token_commitment = None
        self.token_rangeproof = None
        self.token_proof = None
        # reissuance stuff
        self.issue_nonce = None
        self.issue_entropy = None
        super().__init__(unknown, **kwargs)

    def clear_metadata(self, *args, **kwargs):
        """Removes metadata like derivations, utxos etc except final or partial sigs"""
        super().clear_metadata(*args, **kwargs)
        self.range_proof = None
        self.value_blinding_factor = None
        self.asset_blinding_factor = None
        self.value = None
        self.asset = None
        # issuance stuff
        self.issue_value = None
        self.issue_commitment = None
        self.issue_rangeproof = None
        self.issue_proof = None  # Explicit value proof
        self.issue_nonce = None
        self.issue_entropy = None
        # reissuance token stuff
        self.token_value = None
        self.token_commitment = None
        self.token_rangeproof = None
        self.token_proof = None
        # reissuance stuff
        self.issue_nonce = None
        self.issue_entropy = None

    def unblind(self, blinding_key):
        if self.range_proof is None:
            return

        pk = slip77.blinding_key(blinding_key, self.utxo.script_pubkey)
        try:
            value, asset, vbf, in_abf, extra, min_value, max_value = unblind(
                self.utxo.ecdh_pubkey,
                pk.secret,
                self.range_proof,
                self.utxo.value,
                self.utxo.asset,
                self.utxo.script_pubkey,
            )
        # failed to unblind
        except:
            return
        # verify
        gen = secp256k1.generator_generate_blinded(asset, in_abf)
        if gen != secp256k1.generator_parse(self.utxo.asset):
            raise PSBTError("Invalid asset commitment")
        cmt = secp256k1.pedersen_commit(vbf, value, gen)
        if cmt != secp256k1.pedersen_commitment_parse(self.utxo.value):
            raise PSBTError("Invalid value commitment")

        self.asset = asset
        self.value = value
        self.asset_blinding_factor = in_abf
        self.value_blinding_factor = vbf

    @property
    def has_issuance(self):
        pass

    @property
    def asset_issuance(self):
        pass

    @property
    def vin(self):
        return LTransactionInput(
            self.txid,
            self.vout,
            sequence=(self.sequence or 0xFFFFFFFF),
            asset_issuance=self.asset_issuance,
        )

    @property
    def blinded_vin(self):
        pass

    def read_value(self, stream, k):
        # standard bitcoin stuff
        if (b"\xfc\x08elements" not in k) and (b"\xfc\x04pset" not in k):
            super().read_value(stream, k)
        elif k == b"\xfc\x04pset\x0e":
            # range proof is very large,
            # so we don't load it if compress flag is set.
            if self.compress:
                skip_string(stream)
            else:
                self.range_proof = read_string(stream)
        elif k == b"\xfc\x04pset\x02":
            if self.compress:
                skip_string(stream)
            else:
                self.issue_rangeproof = read_string(stream)
        elif k == b"\xfc\x04pset\x03":
            if self.compress:
                skip_string(stream)
            else:
                self.token_rangeproof = read_string(stream)
        else:
            v = read_string(stream)
            # liquid-specific fields
            if k == b"\xfc\x08elements\x00":
                self.value = int.from_bytes(v, "little")
            elif k == b"\xfc\x08elements\x01":
                self.value_blinding_factor = v
            elif k == b"\xfc\x08elements\x02":
                self.asset = v
            elif k == b"\xfc\x08elements\x03":
                self.asset_blinding_factor = v
            elif k == b"\xfc\x04pset\x00":
                self.issue_value = int.from_bytes(v, "little")
            elif k == b"\xfc\x04pset\x01":
                self.issue_commitment = v
            elif k == b"\xfc\x04pset\x0f":
                self.issue_proof = v
            elif k == b"\xfc\x04pset\x0a":
                self.token_value = int.from_bytes(v, "little")
            elif k == b"\xfc\x04pset\x0b":
                self.token_commitment = v
            elif k == b"\xfc\x04pset\x0c":
                self.issue_nonce = v
            elif k == b"\xfc\x04pset\x0d":
                self.issue_entropy = v
            elif k == b"\xfc\x04pset\x10":
                self.token_proof = v
            else:
                self.unknown[k] = v

    def write_to(self, stream, skip_separator=False, **kwargs) -> int:
        r = super().write_to(stream, skip_separator=True, **kwargs)
        # liquid-specific keys
        if self.value is not None:
            r += ser_string(stream, b"\xfc\x08elements\x00")
            r += ser_string(stream, self.value.to_bytes(8, "little"))
        if self.value_blinding_factor is not None:
            r += ser_string(stream, b"\xfc\x08elements\x01")
            r += ser_string(stream, self.value_blinding_factor)
        if self.asset is not None:
            r += ser_string(stream, b"\xfc\x08elements\x02")
            r += ser_string(stream, self.asset)
        if self.asset_blinding_factor is not None:
            r += ser_string(stream, b"\xfc\x08elements\x03")
            r += ser_string(stream, self.asset_blinding_factor)
        if self.range_proof is not None:
            r += ser_string(stream, b"\xfc\x04pset\x0e")
            r += ser_string(stream, self.range_proof)
        if self.issue_value:
            r += ser_string(stream, b"\xfc\x04pset\x00")
            r += ser_string(stream, self.issue_value.to_bytes(8, "little"))
        if self.token_value:
            r += ser_string(stream, b"\xfc\x04pset\x0a")
            r += ser_string(stream, self.token_value.to_bytes(8, "little"))
        if self.issue_commitment:
            r += ser_string(stream, b"\xfc\x04pset\x01")
            r += ser_string(stream, self.issue_commitment)
        if self.issue_proof:
            r += ser_string(stream, b"\xfc\x04pset\x0f")
            r += ser_string(stream, self.issue_proof)
        if self.issue_rangeproof:
            r += ser_string(stream, b"\xfc\x04pset\x02")
            r += ser_string(stream, self.issue_rangeproof)
        if self.token_commitment:
            r += ser_string(stream, b"\xfc\x04pset\x0b")
            r += ser_string(stream, self.token_commitment)
        if self.issue_nonce:
            r += ser_string(stream, b"\xfc\x04pset\x0c")
            r += ser_string(stream, self.issue_nonce)
        if self.issue_entropy:
            r += ser_string(stream, b"\xfc\x04pset\x0d")
            r += ser_string(stream, self.issue_entropy)
        if self.token_proof:
            r += ser_string(stream, b"\xfc\x04pset\x10")
            r += ser_string(stream, self.token_proof)
        if self.token_rangeproof:
            r += ser_string(stream, b"\xfc\x04pset\x03")
            r += ser_string(stream, self.token_rangeproof)
        # separator
        if not skip_separator:
            r += stream.write(b"\x00")
        return r


class LOutputScope(OutputScope):
    def __init__(self, unknown: dict = {}, vout=None, **kwargs):
        # liquid stuff
        self.value_commitment = None
        self.value_blinding_factor = None
        self.asset_commitment = None
        self.asset_blinding_factor = None
        self.range_proof = None
        self.surjection_proof = None
        self.ecdh_pubkey = None
        self.blinding_pubkey = None
        self.asset = None
        self.blinder_index = None
        self.value_proof = None
        self.asset_proof = None
        if vout:
            self.asset = vout.asset
        self._verified = False
        # super calls parse_unknown() at the end
        super().__init__(unknown, vout=vout, **kwargs)

    @property
    def is_verified(self):
        pass

    def verify(self):
        pass

    def clear_metadata(self, *args, **kwargs):
        """Removes metadata like derivations, utxos etc except final or partial sigs"""
        super().clear_metadata(*args, **kwargs)
        self.range_proof = None
        self.surjection_proof = None
        self.value_blinding_factor = None
        self.asset_blinding_factor = None
        self.asset_proof = None
        self.value_proof = None
        if self.value_commitment:
            self.value = None
        if self.asset_commitment:
            self.asset = None
        self.blinder_index = None

    @property
    def vout(self):
        return LTransactionOutput(
            self.asset or self.asset_commitment,
            self.value if self.value is not None else self.value_commitment,
            self.script_pubkey,
            None if self.asset else self.ecdh_pubkey,
        )

    @property
    def blinded_vout(self):
        pass

    def reblind(self, nonce, blinding_pubkey=None, extra_message=b""):
        """
        Re-generates range-proof with particular nonce
        and includes extra message in the range proof.
        This message can contain some useful info like a label or whatever else.
        """
        pass

    def read_value(self, stream, k):
        if (b"\xfc\x08elements" not in k) and (b"\xfc\x04pset" not in k):
            super().read_value(stream, k)
        # range proof and surjection proof are very large,
        # so we don't load them if compress flag is set.
        elif k in [b"\xfc\x08elements\x04", b"\xfc\x04pset\x04"]:
            if self.compress:
                skip_string(stream)
            else:
                self.range_proof = read_string(stream)
        elif k in [b"\xfc\x08elements\x05", b"\xfc\x04pset\x05"]:
            if self.compress:
                skip_string(stream)
            else:
                self.surjection_proof = read_string(stream)
        else:
            v = read_string(stream)
            # liquid-specific fields
            if k in [b"\xfc\x08elements\x00", b"\xfc\x04pset\x01"]:
                self.value_commitment = v
            elif k == b"\xfc\x08elements\x01":
                self.value_blinding_factor = v
            elif k == b"\xfc\x04pset\x02":
                self.asset = v
            elif k in [b"\xfc\x08elements\x02", b"\xfc\x04pset\x03"]:
                self.asset_commitment = v
            elif k == b"\xfc\x08elements\x03":
                self.asset_blinding_factor = v
            elif k in [b"\xfc\x08elements\x06", b"\xfc\x04pset\x06"]:
                self.blinding_pubkey = v
            elif k in [b"\xfc\x08elements\x07", b"\xfc\x04pset\x07"]:
                self.ecdh_pubkey = v
            elif k == b"\xfc\x04pset\x08":
                self.blinder_index = int.from_bytes(v, "little")
            elif k == b"\xfc\x04pset\x09":
                self.value_proof = v
            elif k == b"\xfc\x04pset\x0a":
                self.asset_proof = v
            else:
                self.unknown[k] = v

    @property
    def is_blinded(self):
        # TODO: not great
        pass

    def write_to(self, stream, skip_separator=False, version=None, **kwargs) -> int:
        # TODO: super.write_to()
        r = super().write_to(stream, skip_separator=True, version=version, **kwargs)
        # liquid-specific keys
        if self.asset is not None and version == 2:
            r += ser_string(stream, b"\xfc\x04pset\x02")
            r += ser_string(stream, self.asset)
        if self.value_commitment is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x01")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x00")
            r += ser_string(stream, self.value_commitment)
        if self.value_blinding_factor is not None:
            r += ser_string(stream, b"\xfc\x08elements\x01")
            r += ser_string(stream, self.value_blinding_factor)
        if self.asset_commitment is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x03")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x02")
            r += ser_string(stream, self.asset_commitment)
        if self.asset_blinding_factor is not None:
            r += ser_string(stream, b"\xfc\x08elements\x03")
            r += ser_string(stream, self.asset_blinding_factor)
        if self.blinding_pubkey is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x06")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x06")
            r += ser_string(stream, self.blinding_pubkey)
        if self.ecdh_pubkey is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x07")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x07")
            r += ser_string(stream, self.ecdh_pubkey)
        # for some reason keys 04 and 05 are serialized after 07
        if self.range_proof is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x04")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x04")
            r += ser_string(stream, self.range_proof)
        if self.surjection_proof is not None:
            if version == 2:
                r += ser_string(stream, b"\xfc\x04pset\x05")
            else:
                r += ser_string(stream, b"\xfc\x08elements\x05")
            r += ser_string(stream, self.surjection_proof)
        if self.blinder_index is not None:
            r += ser_string(stream, b"\xfc\x04pset\x08")
            r += ser_string(stream, self.blinder_index.to_bytes(4, "little"))
        if self.value_proof is not None:
            r += ser_string(stream, b"\xfc\x04pset\x09")
            r += ser_string(stream, self.value_proof)
        if self.asset_proof is not None:
            r += ser_string(stream, b"\xfc\x04pset\x0a")
            r += ser_string(stream, self.asset_proof)
        # separator
        if not skip_separator:
            r += stream.write(b"\x00")
        return r


class PSET(PSBT):
    MAGIC = b"pset\xff"
    PSBTIN_CLS = LInputScope
    PSBTOUT_CLS = LOutputScope
    TX_CLS = LTransaction

    def unblind(self, blinding_key):
        for inp in self.inputs:
            inp.unblind(blinding_key)

    def txseed(self, seed: bytes):
        pass

    def blind(self, seed: bytes):
        pass

    def fee(self):
        pass

    @property
    def blinded_tx(self):
        pass

    def sighash_segwit(
        self,
        input_index,
        script_pubkey,
        value,
        sighash=(LSIGHASH.ALL | LSIGHASH.RANGEPROOF),
    ):
        pass

    def sighash_legacy(self, *args, **kwargs):
        pass

    # def sign_with(self, root, sighash=(LSIGHASH.ALL | LSIGHASH.RANGEPROOF)) -> int:
    # TODO: change back to sighash rangeproof when deployed
    def sign_with(self, root, sighash=LSIGHASH.ALL) -> int:
        pass

    @property
    def is_verified(self):
        pass

    def verify(self, *args, **kwargs):
        """Checks that all commitments, values and assets are consistent"""
        pass

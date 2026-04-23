from ..psbtview import *
from .pset import *
import hashlib


def skip_commitment(stream):
    c = stream.read(1)
    if len(c) != 1:
        raise PSBTError("Unexpected end of stream")
    if c == b"\x00":  # None
        return 1
    if c == b"\x01":  # unconfidential
        r = stream.seek(8, 1)
        return 9
    # confidential
    r = stream.seek(32, 1)
    return 33


class GlobalLTransactionView(GlobalTransactionView):
    """
    Global liquid transaction in PSET is
    - unsigned (with empty scriptsigs)
    - doesn't have witness
    """

    NUM_VIN_OFFSET = 5  # version + marker

    def __init__(self, *args, **kwargs):
        self._num_vout_offset = None
        super().__init__(*args, **kwargs)

    @property
    def num_vout_offset(self):
        pass

    @property
    def num_vout(self):
        pass

    @property
    def vout0_offset(self):
        pass

    def vin(self, i):
        if i < 0 or i >= self.num_vin:
            raise PSBTError("Invalid input index")
        self.stream.seek(self.vin0_offset)
        for j in range(i):
            self._skip_input()
        return LTransactionInput.read_from(self.stream)

    def _skip_input(self):
        off = 32 + 4 + 5
        self.stream.seek(32, 1)  # txid
        vout = int.from_bytes(self.stream.read(4), "little")
        self.stream.seek(5, 1)  # scriptsig, sequence
        is_pegin = False
        if vout != 0xFFFFFFFF:
            is_pegin = vout & (1 << 30) != 0
            has_issuance = vout & (1 << 31) != 0
            if has_issuance:
                self.stream.seek(32 + 32, 1)  # nonce, entropy
                off += 64
                off += skip_commitment(self.stream)  # amount commitment
                off += skip_commitment(self.stream)  # token commitment
        return off

    def _skip_output(self):
        """Seeks over one output"""
        self.stream.seek(33, 1)  # asset
        c = self.stream.read(1)
        if c != b"\x01":
            self.stream.seek(32, 1)  # confidential
        else:
            self.stream.seek(8, 1)  # unconfidential
        c = self.stream.read(1)
        if c != b"\x00":
            self.stream.seek(32, 1)  # ecdh_pubkey
        l = compact.read_from(self.stream)
        self.stream.seek(l, 1)  # scriptpubkey

    def vout(self, i):
        if i < 0 or i >= self.num_vout:
            raise PSBTError("Invalid input index")
        self.stream.seek(self.vout0_offset)
        n = i
        while n:
            self._skip_output()
            n -= 1
        return LTransactionOutput.read_from(self.stream)


class PSETView(PSBTView):
    """
    Constructor shouldn't be used directly. PSBTView.view_from(stream) should be used instead.
    Either version should be 2 or tx_offset should be int, otherwise you get an error
    """

    MAGIC = b"pset\xff"
    PSBTIN_CLS = LInputScope
    PSBTOUT_CLS = LOutputScope
    TX_CLS = GlobalLTransactionView

    def clear_cache(self):
        # cache for digests
        pass

    def vin(self, i, compress=None):
        return self.input(i, True).vin

    def blinded_vin(self, i, compress=None):
        pass

    def vout(self, i, compress=None):
        return self.output(i, compress=compress).vout

    def blinded_vout(self, i, compress=None):
        pass

    def hash_issuances(self):
        pass

    def _hash_to(self, h, l):
        pass

    def hash_rangeproofs(self):
        pass

    def hash_outputs(self):
        pass

    def sighash_segwit(
        self,
        input_index,
        script_pubkey,
        value,
        sighash=(LSIGHASH.ALL | LSIGHASH.RANGEPROOF),
    ):
        pass

    def sighash_legacy(self, input_index, script_pubkey, sighash=SIGHASH.ALL):
        raise NotImplementedError()

    def sighash_taproot(
        self, input_index, script_pubkeys, values, sighash=SIGHASH.DEFAULT
    ):
        """check out bip-341"""
        raise NotImplementedError()

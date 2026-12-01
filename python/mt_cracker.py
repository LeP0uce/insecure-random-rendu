# Outil d'attaque pédagogique : reconstruit l'état du Mersenne Twister de Python
# à partir de 624 sorties de 32 bits, puis prédit toutes les suivantes.
# Principe : chaque sortie est un mot de l'état passé par une fonction de
# "tempering" (décalages et XOR) qui se défait étape par étape.

import random

MASK32 = 0xFFFFFFFF


def _undo_right_shift_xor(y: int, shift: int) -> int:
    x = y
    for _ in range(32 // shift + 1):
        x = y ^ (x >> shift)
    return x & MASK32


def _undo_left_shift_xor_and(y: int, shift: int, mask: int) -> int:
    x = y
    for _ in range(32 // shift + 1):
        x = y ^ ((x << shift) & mask)
    return x & MASK32


def untemper(y: int) -> int:
    """Inverse exact du tempering de MT19937 (les 4 étapes, dans l'ordre inverse)."""
    y = _undo_right_shift_xor(y, 18)
    y = _undo_left_shift_xor_and(y, 15, 0xEFC60000)
    y = _undo_left_shift_xor_and(y, 7, 0x9D2C5680)
    y = _undo_right_shift_xor(y, 11)
    return y


def clone_from_outputs(outputs: list[int]) -> random.Random:
    """Renvoie un générateur dans le même état que celui qui a produit ces 624 sorties."""
    if len(outputs) != 624:
        raise ValueError("Il faut exactement 624 sorties de 32 bits consécutives")
    state = [untemper(o) for o in outputs]
    clone = random.Random()
    clone.setstate((3, tuple(state + [624]), None))
    return clone


def candidates_around_time(approx_seconds: int, window: int, token_for_seed) -> list[str]:
    """Graine = heure : on regénère le jeton pour chaque seconde de la fenêtre."""
    return [token_for_seed(t) for t in range(approx_seconds - window, approx_seconds + window + 1)]

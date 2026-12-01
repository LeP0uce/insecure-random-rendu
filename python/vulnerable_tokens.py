# VULNÉRABLE : CWE-338
# Le module random de Python utilise le Mersenne Twister (MT19937) :
# excellent pour des simulations, mais PAS pour des secrets.
# Son état fait 624 mots de 32 bits ; chaque sortie est une transformation
# réversible d'un mot de cet état. 624 sorties observées = état complet retrouvé.
# La documentation Python le dit : random ne doit pas servir à la sécurité, utiliser secrets.

import random
import time

_rng = random.Random()  # une instance partagée, comme dans beaucoup d'applications


def next_order_number() -> int:
    """Valeur publique : numéro de commande, identifiant visible, captcha..."""
    return _rng.getrandbits(32)


def new_reset_token() -> str:
    """Valeur secrète : 128 bits en hexadécimal. Elle a l'air solide, mais elle est prévisible."""
    return f"{_rng.getrandbits(128):032x}"


def token_seeded_with_time(seconds: int) -> str:
    """Erreur classique : graine = heure (en secondes)."""
    r = random.Random(seconds)
    return f"{r.getrandbits(128):032x}"


def new_reset_token_seeded_with_time() -> str:
    return token_seeded_with_time(int(time.time()))


if __name__ == "__main__":
    print("Numéro de commande :", next_order_number())
    print("Jeton de reset     :", new_reset_token())
    print("Jeton (graine = heure) :", new_reset_token_seeded_with_time())

# CORRIGÉ : module secrets (Python 3.6+).
# secrets s'appuie sur la source d'aléa du système d'exploitation (os.urandom) :
# pas d'état à retrouver, pas de graine à deviner.
# Équivalents : random.SystemRandom() si on a besoin de l'interface de random.

import secrets

TOKEN_BYTES = 32  # 256 bits


def new_reset_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def new_six_digit_code() -> str:
    # 1 million de possibilités : il faut limiter le nombre d'essais côté serveur.
    return f"{secrets.randbelow(1_000_000):06d}"


def tokens_match(received: str, expected: str) -> bool:
    # Comparaison en temps constant : ne révèle pas, par le temps de réponse,
    # combien de caractères sont corrects.
    return secrets.compare_digest(received, expected)


if __name__ == "__main__":
    print("Jeton de reset    :", new_reset_token())
    print("Autre jeton       :", new_reset_token())
    print("Code à 6 chiffres :", new_six_digit_code())

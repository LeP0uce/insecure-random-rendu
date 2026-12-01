# Preuve vérifiable côté Python. Lancer : python3 test_insecure_random.py
import secrets
import time

import mt_cracker
import secure_tokens
import vulnerable_tokens


def check(condition: bool, message: str) -> None:
    assert condition, message
    print("OK ", message)


def main() -> None:
    observed = [vulnerable_tokens.next_order_number() for _ in range(624)]
    clone = mt_cracker.clone_from_outputs(observed)
    predicted = [f"{clone.getrandbits(128):032x}" for _ in range(5)]
    real = [vulnerable_tokens.new_reset_token() for _ in range(5)]
    check(predicted == real, "random : 5 jetons suivants prédits après 624 sorties publiques")

    t = int(time.time())
    victim = vulnerable_tokens.token_seeded_with_time(t)
    candidates = mt_cracker.candidates_around_time(t + 30, 60, vulnerable_tokens.token_seeded_with_time)
    check(victim in candidates, f"random(heure) : jeton retrouvé parmi {len(candidates)} candidats")

    outputs = [secrets.randbits(32) for _ in range(624)]
    clone = mt_cracker.clone_from_outputs(outputs)
    check(clone.getrandbits(32) != secrets.randbits(32), "secrets : la même attaque ne prédit rien")

    token = secure_tokens.new_reset_token()
    check(len(token) == 43, "jeton sûr : 32 octets = 43 caractères")
    check(len({secure_tokens.new_reset_token() for _ in range(10_000)}) == 10_000,
          "jeton sûr : aucun doublon sur 10 000 jetons")
    check(secure_tokens.tokens_match(token, token) and not secure_tokens.tokens_match(token, "x" * 43),
          "comparaison en temps constant fonctionnelle")
    print("Tous les tests passent")


if __name__ == "__main__":
    main()

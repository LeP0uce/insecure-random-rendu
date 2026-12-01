import java.util.Random;

// VULNÉRABLE : CWE-338 / CERT MSC02-J
// Les jetons de réinitialisation de mot de passe sont tirés avec java.util.Random.
// java.util.Random est un générateur à congruence linéaire (LCG) sur 48 bits :
//     etat = (etat * 0x5DEECE66D + 0xB) mod 2^48
// Il est fait pour des simulations ou des jeux, pas pour des secrets.
// Deux erreurs sont montrées :
//   1. une graine tirée de l'heure  -> l'attaquant n'a que quelques milliers de graines à tester
//   2. un même Random qui sert aussi à des valeurs PUBLIQUES -> l'attaquant retrouve l'état interne
public class VulnerableTokenService {

    private final Random random;

    // Erreur 2 : une seule instance partagée, graine par défaut (non choisie par le développeur).
    public VulnerableTokenService() {
        this.random = new Random();
    }

    // Valeur publique : numéro de commande affiché au client.
    public int nextOrderNumber() {
        return random.nextInt();
    }

    // Valeur secrète : jeton envoyé par e-mail pour réinitialiser un mot de passe.
    // 64 bits affichés en hexadécimal : il "a l'air" solide, mais il est prévisible.
    public String newResetToken() {
        return toToken(random.nextInt(), random.nextInt());
    }

    // Erreur 1 : nouveau Random à chaque demande, graine = heure courante en millisecondes.
    public static String newResetTokenSeededWithTime() {
        return tokenForSeed(System.currentTimeMillis());
    }

    public static String tokenForSeed(long seed) {
        Random r = new Random(seed);
        return toToken(r.nextInt(), r.nextInt());
    }

    static String toToken(int high, int low) {
        return String.format("%08x%08x", high, low);
    }

    public static void main(String[] args) {
        VulnerableTokenService service = new VulnerableTokenService();
        System.out.println("Numéro de commande : " + service.nextOrderNumber());
        System.out.println("Jeton de reset     : " + service.newResetToken());
        System.out.println("Jeton (graine = heure) : " + newResetTokenSeededWithTime());
    }
}

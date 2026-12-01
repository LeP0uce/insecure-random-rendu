import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.SplittableRandom;
import java.util.UUID;

// Pièges et contre-exemples de la fiche.
public class Pitfalls {

    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();

        // 1. Un setSeed prévisible peut affaiblir un SecureRandom, selon l'algorithme.
        System.out.println("1. SecureRandom + setSeed(42)");
        SecureRandom a = SecureRandom.getInstance("SHA1PRNG");
        SecureRandom b = SecureRandom.getInstance("SHA1PRNG");
        a.setSeed(42L);           // appelé AVANT le premier tirage : la graine REMPLACE l'entropie
        b.setSeed(42L);
        byte[] ba = new byte[8], bb = new byte[8];
        a.nextBytes(ba);
        b.nextBytes(bb);
        System.out.println("   SHA1PRNG n°1 : " + hex.formatHex(ba));
        System.out.println("   SHA1PRNG n°2 : " + hex.formatHex(bb) + "  -> identiques : " + Arrays.equals(ba, bb));

        SecureRandom c = new SecureRandom();
        SecureRandom d = new SecureRandom();
        c.setSeed(42L);           // algorithme par défaut : la graine COMPLÈTE l'entropie
        d.setSeed(42L);
        byte[] bc = new byte[8], bd = new byte[8];
        c.nextBytes(bc);
        d.nextBytes(bd);
        System.out.println("   défaut (" + c.getAlgorithm() + ") : " + hex.formatHex(bc) + " / " + hex.formatHex(bd)
                + "  -> identiques : " + Arrays.equals(bc, bd));

        // 2. UUID.randomUUID() : SecureRandom d'après la Javadoc, mais ce n'est pas un format de jeton.
        System.out.println("2. UUID.randomUUID()");
        UUID uuid = UUID.randomUUID();
        System.out.println("   " + uuid + "  version " + uuid.version()
                + " : 128 bits dont 6 fixes -> 122 bits aléatoires");

        // 3. SplittableRandom / ThreadLocalRandom : rapides, pas faits pour la sécurité.
        System.out.println("3. SplittableRandom avec la même graine");
        SplittableRandom s1 = new SplittableRandom(2026);
        SplittableRandom s2 = new SplittableRandom(2026);
        System.out.println("   " + s1.nextLong() + " / " + s2.nextLong() + "  -> même suite");

        // 4. Graine fixe "pour les tests" oubliée en production.
        System.out.println("4. new Random(12345) : toujours le même jeton");
        System.out.println("   " + VulnerableTokenService.tokenForSeed(12345) + " / "
                + VulnerableTokenService.tokenForSeed(12345));
    }
}

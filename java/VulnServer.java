import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.Random;

// Petit serveur vulnérable pour s'entraîner À LA MAIN.
// Il utilise UN SEUL java.util.Random pour les numéros de commande (publics)
// ET pour le jeton de reset (secret) : c'est la faille.
//
// Lancer :  javac VulnServer.java && java VulnServer
// Puis dans le navigateur :
//   http://localhost:8000/order         -> un numéro public (ouvre-le 2 fois)
//   http://localhost:8000/victim-token  -> le jeton "envoyé à la victime"
public class VulnServer {

    // L'état est caché côté serveur. L'attaquant ne le voit jamais.
    private static final Random random = new Random();

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(8000), 0);

        server.createContext("/order", ex -> {
            String body = "Numero de commande : " + random.nextInt() + "\n";
            send(ex, body);
        });

        server.createContext("/victim-token", ex -> {
            String token = String.format("%08x%08x", random.nextInt(), random.nextInt());
            send(ex, "Jeton envoye a la victime : " + token + "\n");
        });

        server.createContext("/", ex -> send(ex,
            "Serveur vulnerable.\n" +
            "  /order        -> numero public (ouvre 2 fois)\n" +
            "  /victim-token -> jeton secret de la victime\n"));

        server.start();
        System.out.println("Serveur demarre sur http://localhost:8000");
        System.out.println("Ordre : /order deux fois, puis attaque, puis /victim-token.");
    }

    static void send(com.sun.net.httpserver.HttpExchange ex, String body) throws java.io.IOException {
        byte[] b = body.getBytes("UTF-8");
        ex.sendResponseHeaders(200, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }
}

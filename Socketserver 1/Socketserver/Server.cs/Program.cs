using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

class Program
{
    const int DefaultPort = 5050;
    static readonly SslProtocols Tls = SslProtocols.Tls12 | SslProtocols.Tls13;
    static readonly List<StreamWriter> Clients = new();

    static void Main()
    {
        try
        {
            string mode = Ask("Server oder Client starten? (s/c)", "s").ToLowerInvariant();
            if (mode == "s") RunServer();
            else if (mode == "c") RunClient();
            else Console.WriteLine("Bitte s oder c eingeben.");
        }
        catch (Exception e)
        {
            Console.WriteLine($"[Fehler] {e.Message}");
        }
    }

    // ===================== Server =====================

    static void RunServer()
    {
        string name = Ask("Servername", "Server");
        string certPath = Ask("Pfad zu zertifikat.p12", FindUp("zertifikat.p12"));
        using var cert = new X509Certificate2(certPath, ReadPassword(), X509KeyStorageFlags.UserKeySet);
        int port = int.Parse(Ask("Port", DefaultPort.ToString()));

        var listener = new TcpListener(IPAddress.Any, port);   // auf allen Netzwerkkarten lauschen
        listener.Start();
        Console.WriteLine($"[{name}] TLS-Server läuft auf Port {port}.");

        // Thread: was der Server tippt, geht an alle Clients
        new Thread(() =>
        {
            while (Console.ReadLine() is string line)
                if (line.Trim() != "") Broadcast(ChatMessageFormatter.Format(name, line), null);
        }).Start();

        // Hauptschleife: auf Clients warten, jeder bekommt einen eigenen Thread
        while (true)
        {
            TcpClient client = listener.AcceptTcpClient();
            new Thread(() => HandleClient(client, cert)).Start();
        }
    }

    static void HandleClient(TcpClient tcp, X509Certificate2 cert)
    {
        StreamWriter? writer = null;
        try
        {
            using var tls = new SslStream(tcp.GetStream());
            tls.AuthenticateAsServer(new SslServerAuthenticationOptions
            {
                ServerCertificate = cert,
                EnabledSslProtocols = Tls
            });

            var reader = new StreamReader(tls);
            writer = new StreamWriter(tls) { AutoFlush = true };
            lock (Clients) Clients.Add(writer);
            Console.WriteLine("[Server] Client verbunden.");

            // ReadLine liefert null, wenn der Client die Verbindung schließt
            while (reader.ReadLine() is string message)
            {
                Console.WriteLine(message);
                Broadcast(message, writer);
            }
            Console.WriteLine("[Server] Client getrennt.");
        }
        catch (Exception e)
        {
            Console.WriteLine($"[Server] Verbindung abgebrochen: {e.Message}");
        }
        finally
        {
            if (writer != null) lock (Clients) Clients.Remove(writer);
            tcp.Close();
        }
    }

    static void Broadcast(string message, StreamWriter? sender)
    {
        StreamWriter[] targets;
        lock (Clients) targets = Clients.ToArray();

        foreach (var client in targets)
        {
            if (client == sender) continue;   // nicht an den Absender zurückschicken
            try { lock (client) client.WriteLine(message); }
            catch (Exception) { }             // Client hat sich gerade getrennt
        }
    }

    // ===================== Client =====================

    static void RunClient()
    {
        string ip = Ask("Server-IP", "127.0.0.1");
        string name = Ask("Benutzername", "Client");
        using var trusted = new X509Certificate2(Ask("Pfad zu zertifikat.crt", FindUp("zertifikat.crt")));
        int port = int.Parse(Ask("Port", DefaultPort.ToString()));

        using var tcp = new TcpClient(ip, port);

        // Server nur akzeptieren, wenn sein Zertifikat denselben Fingerabdruck wie zertifikat.crt hat
        string expected = trusted.GetCertHashString(HashAlgorithmName.SHA256);
        using var tls = new SslStream(tcp.GetStream(), false,
            (_, serverCert, _, _) => serverCert?.GetCertHashString(HashAlgorithmName.SHA256) == expected);

        tls.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = ip,
            EnabledSslProtocols = Tls,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });
        Console.WriteLine("[Client] Sicher mit dem Server verbunden.");

        var reader = new StreamReader(tls);
        var writer = new StreamWriter(tls) { AutoFlush = true };

        // Thread: Nachrichten vom Server empfangen
        new Thread(() =>
        {
            try { while (reader.ReadLine() is string message) Console.WriteLine(message); }
            catch (IOException) { }
            Console.WriteLine("[Client] Verbindung zum Server getrennt.");
            Environment.Exit(0);
        }).Start();

        // Hauptthread: Eingaben an den Server senden
        while (Console.ReadLine() is string line)
            if (line.Trim() != "") writer.WriteLine(ChatMessageFormatter.Format(name, line));
    }

    // ===================== Hilfsmethoden =====================

    // Frage stellen, bei leerer Eingabe den Standardwert nehmen
    static string Ask(string question, string fallback)
    {
        Console.Write($"{question} [{fallback}]: ");
        string input = (Console.ReadLine() ?? "").Trim().Trim('"');
        return input == "" ? fallback : input;
    }

    // Datei im Programmordner oder einem übergeordneten Ordner suchen
    static string FindUp(string file)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string path = Path.Combine(dir.FullName, file);
            if (File.Exists(path)) return path;
        }
        return file;
    }

    // Passwort einlesen, ohne es anzuzeigen
    static string ReadPassword()
    {
        Console.Write("Passwort für die .p12-Datei: ");
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";

        var password = new StringBuilder();
        ConsoleKeyInfo key;
        while ((key = Console.ReadKey(intercept: true)).Key != ConsoleKey.Enter)
        {
            if (key.Key == ConsoleKey.Backspace) { if (password.Length > 0) password.Length--; }
            else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
        }
        Console.WriteLine();
        return password.ToString();
    }
}

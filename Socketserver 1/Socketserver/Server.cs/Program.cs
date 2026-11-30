using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

class Program
{
    private const int Port = 5000;
    private static readonly List<SslStream> Clients = new();
    private static readonly object ClientsLock = new();
    private static readonly SslProtocols TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
    private static string serverUsername = "Server";

    static int Main()
    {
        try
        {
            Console.Write("Möchtest du den Server oder Client starten? (s/c): ");
            string choice = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();

            if (choice == "s")
            {
                Console.Write("Wähle einen Benutzernamen für den Server: ");
                serverUsername = Console.ReadLine() ?? "";
                if (string.IsNullOrWhiteSpace(serverUsername))
                {
                    serverUsername = "Server";
                }

                StartServer();
                return 0;
            }

            if (choice == "c")
            {
                StartClient();
                return 0;
            }

            Console.Error.WriteLine("Ungültige Eingabe. Bitte s oder c eingeben.");
            return 1;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine($"[Fehler] {exception.Message}");
            return 1;
        }
    }

    private static void StartServer()
    {
        string certificatePath = PromptForCertificatePath("zertifikat.p12");
        using X509Certificate2 certificate = LoadServerCertificate(certificatePath);
        int port = PromptForPort(Port);
        TcpListener listener = StartListener(ref port);
        Console.WriteLine($"[{serverUsername}] TLS-Server gestartet auf Port {port}.");
        new Thread(ServerSendMessages).Start();

        try
        {
            while (true)
            {
                TcpClient client = listener.AcceptTcpClient();
                var clientThread = new Thread(() => HandleClient(client, certificate));
                clientThread.Start();
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private static TcpListener StartListener(ref int port)
    {
        while (true)
        {
            var listener = new TcpListener(IPAddress.Any, port);
            try
            {
                listener.Start();
                return listener;
            }
            catch (SocketException exception) when (
                exception.SocketErrorCode == SocketError.AddressAlreadyInUse)
            {
                listener.Stop();
                Console.Error.WriteLine(
                    $"Port {port} ist bereits belegt. Beende die andere Serverinstanz " +
                    "oder wähle einen freien Port.");
                port = PromptForPort(port == 65535 ? Port : port + 1);
            }
        }
    }

    private static void HandleClient(TcpClient tcpClient, X509Certificate2 certificate)
    {
        SslStream? tlsStream = null;
        try
        {
            tlsStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);
            tlsStream.AuthenticateAsServer(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                EnabledSslProtocols = TlsProtocols
            });

            lock (ClientsLock)
            {
                Clients.Add(tlsStream);
            }

            Console.WriteLine("[Server] Sicherer Client verbunden.");
            byte[] buffer = new byte[1024];

            while (true)
            {
                int bytesRead = tlsStream.Read(buffer, 0, buffer.Length);
                if (bytesRead == 0)
                {
                    break;
                }

                string message = Encoding.UTF8.GetString(buffer, 0, bytesRead);
                Console.WriteLine(message);
                BroadcastMessage(message, tlsStream);
            }
        }
        catch (AuthenticationException exception)
        {
            Console.WriteLine(
                $"[TLS] Handshake mit {tcpClient.Client.RemoteEndPoint} fehlgeschlagen: {exception.Message} " +
                "Prüfe, dass der Client TLS verwendet und denselben Port wie dieser Server.");
        }
        catch (IOException exception)
        {
            Console.WriteLine(
                $"[Server] Verbindung von {tcpClient.Client.RemoteEndPoint} während TLS beendet: " +
                $"{exception.Message}");
        }
        finally
        {
            if (tlsStream != null)
            {
                lock (ClientsLock)
                {
                    Clients.Remove(tlsStream);
                }

                tlsStream.Dispose();
            }

            tcpClient.Close();
        }
    }

    private static void ServerSendMessages()
    {
        while (true)
        {
            Console.Write($"[{serverUsername}]: ");
            string? message = Console.ReadLine();
            if (message == null)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(message))
            {
                BroadcastMessage($"[{serverUsername}]: {message}", null);
            }
        }
    }

    private static void BroadcastMessage(string message, SslStream? sender)
    {
        byte[] data = Encoding.UTF8.GetBytes(message);
        SslStream[] clients;
        lock (ClientsLock)
        {
            clients = Clients.ToArray();
        }

        foreach (SslStream client in clients)
        {
            if (client == sender)
            {
                continue;
            }

            try
            {
                lock (client)
                {
                    client.Write(data, 0, data.Length);
                }
            }
            catch (IOException exception)
            {
                Console.WriteLine($"[Server] Nachricht konnte nicht gesendet werden: {exception.Message}");
            }
            catch (ObjectDisposedException)
            {
                Console.WriteLine("[Server] Ein Client hat die Verbindung bereits geschlossen.");
            }
        }
    }

    private static void StartClient()
    {
        Console.Write("IP-Adresse des Servers (z. B. 127.0.0.1): ");
        string serverIp = (Console.ReadLine() ?? "").Trim();
        if (string.IsNullOrWhiteSpace(serverIp))
        {
            throw new InvalidOperationException("Es wurde keine Server-IP-Adresse eingegeben.");
        }

        Console.Write("Wähle einen Benutzernamen: ");
        string username = Console.ReadLine() ?? "";
        if (string.IsNullOrWhiteSpace(username))
        {
            username = "Client";
        }

        string certificatePath = PromptForCertificatePath("zertifikat.crt");
        using X509Certificate2 trustedCertificate = new(certificatePath);
        using var tcpClient = new TcpClient();
        int port = PromptForPort(Port);
        tcpClient.Connect(serverIp, port);

        RemoteCertificateValidationCallback certificateValidator =
            (_, presentedCertificate, _, _) =>
                presentedCertificate != null && CertificateMatches(presentedCertificate, trustedCertificate);
        using var tlsStream = new SslStream(
            tcpClient.GetStream(),
            leaveInnerStreamOpen: false,
            certificateValidator);

        try
        {
            tlsStream.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = serverIp,
                EnabledSslProtocols = TlsProtocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });
        }
        catch (IOException exception)
        {
            throw new InvalidOperationException(
                $"TLS-Verbindung zu {serverIp}:{port} abgebrochen. Prüfe, dass der Server läuft, " +
                $"im Serverfenster genau Port {port} anzeigt und beide Programme dieselbe TLS-Version verwenden. " +
                "Falls der Server beim Start wegen eines belegten Ports einen anderen Port gewählt hat, " +
                $"gib diesen hier ein. Details: {exception.Message}",
                exception);
        }
        catch (AuthenticationException exception)
        {
            throw new InvalidOperationException(
                $"TLS-Authentifizierung mit {serverIp}:{port} fehlgeschlagen. Prüfe, dass der Client " +
                "das passende zertifikat.crt verwendet und der Server mit dem dazugehörigen zertifikat.p12 läuft. " +
                $"Details: {exception.Message}",
                exception);
        }

        Console.WriteLine("[Client] Sicher mit dem Server verbunden.");

        var receiveThread = new Thread(() =>
        {
            byte[] buffer = new byte[1024];
            try
            {
                while (true)
                {
                    int bytesRead = tlsStream.Read(buffer, 0, buffer.Length);
                    if (bytesRead == 0)
                    {
                        break;
                    }

                    string message = Encoding.UTF8.GetString(buffer, 0, bytesRead);
                    Console.WriteLine($"\n{message}");
                    Console.Write("> ");
                }
            }
            catch (IOException exception)
            {
                Console.WriteLine($"[Client] Empfang beendet: {exception.Message}");
            }
        });

        var sendThread = new Thread(() =>
        {
            try
            {
                while (true)
                {
                    Console.Write("> ");
                    string? message = Console.ReadLine();
                    if (message == null)
                    {
                        return;
                    }

                    if (!string.IsNullOrWhiteSpace(message))
                    {
                        byte[] data = Encoding.UTF8.GetBytes($"[{username}]: {message}");
                        tlsStream.Write(data, 0, data.Length);
                    }
                }
            }
            catch (IOException exception)
            {
                Console.WriteLine($"[Client] Senden fehlgeschlagen: {exception.Message}");
            }
            catch (ObjectDisposedException)
            {
                Console.WriteLine("[Client] Die Verbindung wurde geschlossen.");
            }
        });

        receiveThread.Start();
        sendThread.Start();
        receiveThread.Join();
        sendThread.Join();
    }

    private static int PromptForPort(int defaultPort)
    {
        while (true)
        {
            Console.Write($"Port (1-65535, Enter für {defaultPort}): ");
            string input = (Console.ReadLine() ?? "").Trim();
            if (input.Length == 0)
            {
                return defaultPort;
            }

            if (int.TryParse(input, out int port) && port is >= 1 and <= 65535)
            {
                return port;
            }

            Console.Error.WriteLine("Ungültiger Port. Bitte eine Zahl zwischen 1 und 65535 eingeben.");
        }
    }

    private static X509Certificate2 LoadServerCertificate(string certificatePath)
    {
        Console.Write("Passwort für das .p12-Zertifikat (Eingabe bleibt unsichtbar): ");
        string password = ReadHiddenInput();
        var certificate = new X509Certificate2(
            certificatePath,
            password,
            X509KeyStorageFlags.UserKeySet);

        if (!certificate.HasPrivateKey)
        {
            certificate.Dispose();
            throw new InvalidOperationException("Das .p12-Zertifikat enthält keinen privaten Schlüssel.");
        }

        return certificate;
    }

    private static bool CertificateMatches(
        X509Certificate presentedCertificate,
        X509Certificate2 trustedCertificate)
    {
        byte[] presentedHash = presentedCertificate.GetCertHash(HashAlgorithmName.SHA256);
        byte[] trustedHash = trustedCertificate.GetCertHash(HashAlgorithmName.SHA256);
        return CryptographicOperations.FixedTimeEquals(presentedHash, trustedHash);
    }

    private static string PromptForCertificatePath(string fileName)
    {
        string? discoveredPath = FindFileInParentDirectories(fileName);
        string prompt = discoveredPath == null
            ? $"Pfad zu {fileName}: "
            : $"Pfad zu {fileName} (Enter für {discoveredPath}): ";
        Console.Write(prompt);

        string? enteredPath = Console.ReadLine();
        string selectedPath = string.IsNullOrWhiteSpace(enteredPath)
            ? discoveredPath ?? ""
            : enteredPath.Trim().Trim('"');

        if (string.IsNullOrWhiteSpace(selectedPath) || !File.Exists(selectedPath))
        {
            throw new FileNotFoundException($"Zertifikatsdatei nicht gefunden: {selectedPath}");
        }

        return Path.GetFullPath(selectedPath);
    }

    private static string? FindFileInParentDirectories(string fileName)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory != null)
        {
            string candidate = Path.Combine(directory.FullName, fileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        return null;
    }

    private static string ReadHiddenInput()
    {
        var input = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return input.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (input.Length > 0)
                {
                    input.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                input.Append(key.KeyChar);
            }
        }
    }
}

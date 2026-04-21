using System.Security.Cryptography;
using System.Text;
using System.Net; // For WebUtility

class Program
{
    static void Main(string[] args)
    {
        // Generate RSA 3072-bit key pair
        using (RSA rsa = RSA.Create(3072))
        {
            // Export public key in PEM format
            string publicKeyPem = ExportPublicKeyToPem(rsa);
            Console.WriteLine("Public Key (share with 3rd party):");
            Console.WriteLine(publicKeyPem);

            // Export private key in PEM format
            string privateKeyPem = ExportPrivateKeyToPem(rsa);
            File.WriteAllText("private_key.pem", privateKeyPem);
            Console.WriteLine("Private key saved to private_key.pem");
            Console.WriteLine("Private Key (keep secure):");
            Console.WriteLine(privateKeyPem);

            // Sample: Encrypt some data with public key, base64 encode, then decrypt
            string sampleData = "param1=value1&param2=value2&param3=value3";
            byte[] encryptedBytes = EncryptData(sampleData, rsa.ExportParameters(false));
            string base64Encrypted = Convert.ToBase64String(encryptedBytes);
            Console.WriteLine($"Sample encrypted string: {base64Encrypted}");

            // Simulate URL
            string sampleUrl = $"https://www.example.com/exampleService/service?encRequest={WebUtility.UrlEncode(base64Encrypted)}";

            // Process the URL
            ProcessUrl(sampleUrl, rsa);
            Console.ReadKey();
        }
    }

    static string ExportPublicKeyToPem(RSA rsa)
    {
        byte[] der = rsa.ExportRSAPublicKey();
        string base64 = Convert.ToBase64String(der);
        return $"-----BEGIN PUBLIC KEY-----\n{string.Join("\n", SplitIntoLines(base64, 64))}\n-----END PUBLIC KEY-----";
    }

    static string ExportPrivateKeyToPem(RSA rsa)
    {
        byte[] der = rsa.ExportRSAPrivateKey();
        string base64 = Convert.ToBase64String(der);
        return $"-----BEGIN PRIVATE KEY-----\n{string.Join("\n", SplitIntoLines(base64, 64))}\n-----END PRIVATE KEY-----";
    }

    static string[] SplitIntoLines(string input, int lineLength)
    {
        var lines = new System.Collections.Generic.List<string>();
        for (int i = 0; i < input.Length; i += lineLength)
        {
            lines.Add(input.Substring(i, Math.Min(lineLength, input.Length - i)));
        }
        return lines.ToArray();
    }

    static byte[] EncryptData(string data, RSAParameters publicKey)
    {
        using (RSA rsa = RSA.Create())
        {
            rsa.ImportParameters(publicKey);
            byte[] dataBytes = Encoding.UTF8.GetBytes(data);
            return rsa.Encrypt(dataBytes, RSAEncryptionPadding.OaepSHA256);
        }
    }

    static string DecryptData(byte[] encryptedBytes, RSA rsa)
    {
        byte[] decryptedBytes = rsa.Decrypt(encryptedBytes, RSAEncryptionPadding.OaepSHA256);
        return Encoding.UTF8.GetString(decryptedBytes);
    }

    static void ProcessUrl(string url, RSA rsa)
    {
        // Parse URL and extract encRequest parameter
        Uri uri = new Uri(url);
        string query = uri.Query.TrimStart('?');
        var queryParams = ParseQueryString(query);
        string encRequest;
        if (!queryParams.TryGetValue("encRequest", out encRequest))
        {
            Console.WriteLine("encRequest parameter not found in URL.");
            return;
        }

        // The encRequest is already URL decoded from ParseQueryString
        string decodedEncRequest = encRequest;

        // Base64 decode to get encrypted byte array
        byte[] encryptedBytes;
        try
        {
            encryptedBytes = Convert.FromBase64String(decodedEncRequest);
        }
        catch (FormatException)
        {
            Console.WriteLine("Invalid Base64 string in encRequest.");
            return;
        }

        // Decrypt using private key
        string decryptedString;
        try
        {
            decryptedString = DecryptData(encryptedBytes, rsa);
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Decryption failed. Invalid key or data.");
            return;
        }

        Console.WriteLine("Decrypted parameters:");
        Console.WriteLine(decryptedString);

        // Parse decrypted string (assuming it's key=value&key=value format)
        var parameters = ParseQueryString(decryptedString);
        foreach (var kvp in parameters)
        {
            Console.WriteLine($"{kvp.Key}: {kvp.Value}");
        }
    }

    static System.Collections.Generic.Dictionary<string, string> ParseQueryString(string query)
    {
        var dict = new System.Collections.Generic.Dictionary<string, string>();
        if (string.IsNullOrEmpty(query)) return dict;
        string[] pairs = query.Split('&');
        foreach (string pair in pairs)
        {
            string[] keyValue = pair.Split('=', 2);
            if (keyValue.Length == 2)
            {
                string key = WebUtility.UrlDecode(keyValue[0]);
                string value = WebUtility.UrlDecode(keyValue[1]);
                dict[key] = value;
            }
        }
        return dict;
    }
}

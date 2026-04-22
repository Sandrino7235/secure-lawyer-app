using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web;

namespace LawApp
{
    class Program
    {
        private static readonly HttpClient client;
        // Web app's Download endpoint (from FileUploadController.cs and launchSettings.json)
        private static readonly string downloadUrl = "https://localhost:7297/FileUpload/Upload"; 
        private static readonly string privateKeyPath = "lawyer_private_key.pem";
        private static readonly string publicKeyPath = "lawyer_public_key.pem";

        static Program()
        {
            // Bypass SSL verification for local HTTPS (remove in production)
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true
            };
            client = new HttpClient(handler);
        }

        static async Task Main(string[] args)
        {
            Console.WriteLine("=== Lawyer File Download Application ===");
            Console.WriteLine("Enter your email address:");
            string email = Console.ReadLine();
            Console.WriteLine("Enter the file access code (GUID):");
            string code = Console.ReadLine();

            try
            {
                // Generate or load RSA key pair 
                RSA rsa = RSA.Create(2048);
                if (File.Exists(privateKeyPath) && File.Exists(publicKeyPath))
                {
                    try
                    {
                        string privateKeyPem = File.ReadAllText(privateKeyPath);
                        Console.WriteLine("Loading existing private key...");
                        rsa.ImportFromPem(privateKeyPem);
                    }
                    catch (CryptographicException ex)
                    {
                        Console.WriteLine($"Failed to load private key: {ex.Message}. Generating new keys...");
                        GenerateAndSaveKeyPair(rsa);
                    }
                }
                else
                {
                    Console.WriteLine("Generating new RSA key pair...");
                    GenerateAndSaveKeyPair(rsa);
                }

                // Read the public key to send with the request
                string publicKeyPem = File.ReadAllText(publicKeyPath);

                // Download the encrypted file
                Console.WriteLine("Requesting encrypted file from server...");
                byte[] encryptedData = await DownloadEncryptedFile(email, code, publicKeyPem);
                if (encryptedData == null)
                {
                    Console.WriteLine("Failed to download file.");
                    return;
                }

                // Decrypt the file using hybrid decryption
                Console.WriteLine("Decrypting file...");
                byte[] decryptedFileBytes = await DecryptHybridFile(encryptedData, rsa);
                if (decryptedFileBytes == null)
                {
                    Console.WriteLine("Failed to decrypt file.");
                    return;
                }

                // Save the decrypted file
                string outputPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), $"decrypted_{Guid.NewGuid()}.docx");
                await File.WriteAllBytesAsync(outputPath, decryptedFileBytes);
                Console.WriteLine($"File successfully decrypted and saved at: {outputPath}");

                // Open the file automatically (optional)
                Console.WriteLine("Do you want to open the file? (y/n):");
                string openFile = Console.ReadLine();
                if (openFile?.ToLower() == "y")
                {
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = outputPath,
                        UseShellExecute = true
                    });
                }
            }
            catch (HttpRequestException ex)
            {
                Console.WriteLine($"HTTP error occurred: {ex.Message}");
                if (ex.InnerException != null)
                {
                    Console.WriteLine($"Inner exception: {ex.InnerException.Message}");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"An error occurred: {ex.Message}");
                Console.WriteLine($"Stack trace: {ex.StackTrace}");
            }
            finally
            {
                Console.WriteLine("\nPress any key to exit...");
                Console.ReadKey();
            }
        }

        static void GenerateAndSaveKeyPair(RSA rsa)
        {
            string privateKeyPem = ExportPrivateKeyToPem(rsa);
            string publicKeyPem = ExportPublicKeyToPem(rsa);
            File.WriteAllText(privateKeyPath, privateKeyPem);
            File.WriteAllText(publicKeyPath, publicKeyPem);
            Console.WriteLine("RSA key pair generated and saved.");
        }

        static async Task<byte[]> DownloadEncryptedFile(string email, string code, string publicKey)
        {
            try
            {
                // Create POST request with email, code, and public key
                var requestData = new
                {
                    Email = email,
                    Code = code,
                    LawyerPublicKey = publicKey
                };

                string jsonContent = System.Text.Json.JsonSerializer.Serialize(requestData);
                var content = new StringContent(jsonContent, Encoding.UTF8, "application/json");

                Console.WriteLine($"Sending POST request to {downloadUrl}...");
                var response = await client.PostAsync(downloadUrl, content);

                if (!response.IsSuccessStatusCode)
                {
                    string responseContent = await response.Content.ReadAsStringAsync();
                    Console.WriteLine($"Download failed: {response.StatusCode} {response.ReasonPhrase}");
                    if (!string.IsNullOrEmpty(responseContent))
                    {
                        Console.WriteLine($"Response content: {responseContent}");
                    }
                    return null;
                }

                Console.WriteLine("Encrypted file received from server.");
                return await response.Content.ReadAsByteArrayAsync();
            }
            catch (HttpRequestException ex)
            {
                Console.WriteLine($"HTTP request failed: {ex.Message}");
                if (ex.InnerException != null)
                {
                    Console.WriteLine($"Inner exception: {ex.InnerException.Message}");
                }
                return null;
            }
        }

        static async Task<byte[]> DecryptHybridFile(byte[] encryptedData, RSA rsa)
        {
            try
            {
                using (var stream = new MemoryStream(encryptedData))
                using (var reader = new BinaryReader(stream))
                {
                    // Validate total data length
                    if (stream.Length < 4 + 256 + 4 + 16)
                    {
                        Console.WriteLine($"Received data too short: {stream.Length} bytes. Expected at least {4 + 256 + 4 + 16} bytes.");
                        return null;
                    }

                    // Read and validate the length of the encrypted AES key
                    int encryptedKeyLength = reader.ReadInt32();
                    if (encryptedKeyLength != 256) // Expect 256 bytes for RSA-2048
                    {
                        Console.WriteLine($"Invalid encrypted AES key length: {encryptedKeyLength}. Expected 256.");
                        return null;
                    }
                    Console.WriteLine($"Encrypted AES key length: {encryptedKeyLength} bytes");

                    // Read the encrypted AES key
                    byte[] encryptedAesKey = reader.ReadBytes(encryptedKeyLength);

                    // Read and validate the length of the IV
                    int ivLength = reader.ReadInt32();
                    if (ivLength != 16) // Expect 16 bytes for AES IV
                    {
                        Console.WriteLine($"Invalid IV length: {ivLength}. Expected 16.");
                        return null;
                    }
                    Console.WriteLine($"IV length: {ivLength} bytes");

                    // Read the IV
                    byte[] iv = reader.ReadBytes(ivLength);

                    // Read the remaining data (encrypted file content)
                    byte[] encryptedFileContent = reader.ReadBytes((int)(stream.Length - stream.Position));
                    Console.WriteLine($"Encrypted file content length: {encryptedFileContent.Length} bytes");

                    // Decrypt the AES key using RSA private key
                    byte[] aesKey;
                    try
                    {
                        aesKey = rsa.Decrypt(encryptedAesKey, RSAEncryptionPadding.OaepSHA256);
                        Console.WriteLine("AES key successfully decrypted.");
                    }
                    catch (CryptographicException ex)
                    {
                        Console.WriteLine($"Failed to decrypt AES key: {ex.Message}");
                        return null;
                    }

                    // Decrypt the file content using AES
                    using (var aes = Aes.Create())
                    {
                        aes.Key = aesKey;
                        aes.IV = iv;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;

                        using (var decryptor = aes.CreateDecryptor())
                        using (var msDecrypt = new MemoryStream(encryptedFileContent))
                        using (var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read))
                        using (var msResult = new MemoryStream())
                        {
                            await csDecrypt.CopyToAsync(msResult);
                            byte[] decryptedContent = msResult.ToArray();
                            Console.WriteLine($"File content successfully decrypted. Size: {decryptedContent.Length} bytes");
                            return decryptedContent;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Decryption error: {ex.Message}");
                Console.WriteLine($"Stack trace: {ex.StackTrace}");
                return null;
            }
        }

        static string ExportPrivateKeyToPem(RSA rsa)
        {
            byte[] der = rsa.ExportRSAPrivateKey();
            string base64 = Convert.ToBase64String(der);
            StringBuilder pem = new StringBuilder();
            pem.AppendLine("-----BEGIN RSA PRIVATE KEY-----");
            for (int i = 0; i < base64.Length; i += 64)
            {
                pem.AppendLine(base64.Substring(i, Math.Min(64, base64.Length - i)));
            }
            pem.AppendLine("-----END RSA PRIVATE KEY-----");
            return pem.ToString();
        }

        static string ExportPublicKeyToPem(RSA rsa)
        {
            byte[] der = rsa.ExportSubjectPublicKeyInfo();
            string base64 = Convert.ToBase64String(der);
            StringBuilder pem = new StringBuilder();
            pem.AppendLine("-----BEGIN PUBLIC KEY-----");
            for (int i = 0; i < base64.Length; i += 64)
            {
                pem.AppendLine(base64.Substring(i, Math.Min(64, base64.Length - i)));
            }
            pem.AppendLine("-----END PUBLIC KEY-----");
            return pem.ToString();
        }
    }
}
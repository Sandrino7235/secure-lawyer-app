using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureFileExchange.Filters;
using SecureFileExchange.Models;
using System.IO;
using SecureFileExchange.Store;
using System.Security.Cryptography;
using System.Text;
using Serilog;

namespace SecureFileExchange.Controllers
{
    [Authorize]
    public class FileUploadController : Controller
    {
        private readonly string _uploadPath = Path.Combine("Store/uploads");
        private readonly string _senderPrivateKeyPath = Path.Combine("Store/keys", "sender_private_key.pem");
        private readonly string _senderPublicKeyPath = Path.Combine("Store/keys", "sender_public_key.pem");
        public IActionResult Index()
        {
            List<string?> files = Directory.GetFiles(_uploadPath)
                                           .Select(Path.GetFileName)
                                           .ToList();
            return View(files);
        }
        public IActionResult Upload()
        {
            return View();
        }
        [HttpPost]
        [FileExtensionFilterAttribute(new string[] { ".docx" })]
        public IActionResult Upload(FileUploadModel model, string lawyerEmail)
        {
            string allowedLawyerEmail = "gawdenzbilocca@gmail.com";

            if (model.File == null || model.File.Length == 0 || string.IsNullOrEmpty(lawyerEmail))
            {
                ViewBag.Message = "Please select a DOCX file and enter a valid lawyer email.";
                return View();
            }

            if (!lawyerEmail.Equals(allowedLawyerEmail, StringComparison.OrdinalIgnoreCase))
            {
                ViewBag.Message = "Only the authorized lawyer is allowed to be assigned.";
                return View();
            }

            if (!FileHasher.IsDocxFile(model.File))
            {
                ViewBag.Message = "This file is not a valid DOCX file.";
                return View();
            }

            var filePath = Path.Combine(_uploadPath, model.File.FileName);
            using (var stream = new FileStream(filePath, FileMode.Create))
            {
                model.File.CopyTo(stream);
            }

            using (var hashStream = model.File.OpenReadStream())
            {
                var hash = FileHasher.ComputeSHA256Hash(hashStream);
                var code = Guid.NewGuid().ToString();
                FileStorer.FileAccess.Add(new FileAccessModel
                {
                    FileName = model.File.FileName,
                    UploadedBy = User.Identity?.Name ?? "unknown",
                    LawyerEmail = lawyerEmail,
                    AccessCode = code,
                    FileHash = hash
                });
                ViewBag.Message = $"File uploaded successfully! Share this code with the lawyer: {code}";

            }
            return View();
        }

        [HttpPost("Download")]
        [DownloadAccessAttribute]
        public IActionResult Download([FromBody] FileAccessModel request)
        {
            Log.Information("Download request received: Email: {Email}, Code: {Code}", request.LawyerEmail, request.AccessCode);
            var file = FileStorer.FileAccess.FirstOrDefault(f => f.LawyerEmail == request.LawyerEmail && f.AccessCode == request.AccessCode);
            if (file == null)
            {
                Log.Warning("Unauthorized access attempt. Code: {Code}, Email: {Email}", request.AccessCode, request.LawyerEmail);
                return Unauthorized("Unauthorized.");
            }

            var filePath = Path.Combine(_uploadPath, file.FileName);
            Log.Information("Attempting to access file: {FileName} at {FilePath}", file.FileName, filePath);
            if (!System.IO.File.Exists(filePath))
            {
                Log.Warning("File not found. Code: {Code}, Email: {Email}, File: {FileName}", request.AccessCode, request.LawyerEmail, file.FileName);
                return NotFound("File not found.");
            }

            if (!string.IsNullOrWhiteSpace(request.PublicKey))
            {
                try
                {
                    byte[] fileBytes = System.IO.File.ReadAllBytes(filePath);
                    byte[] publicKeyBytes = Convert.FromBase64String(request.PublicKey);

                    byte[] encryptedFile = this.EncryptionHelper(
                        fileBytes,
                        publicKeyBytes,
                        out byte[] encryptedKey,
                        out byte[] aesIV
                    );

                    using RSA rsa = RSA.Create(2048);
                    byte[] signature = rsa.SignData(fileBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    byte[] publicSigningKey = rsa.ExportSubjectPublicKeyInfo();

                    var response = new
                    {
                        EncryptedFile = Convert.ToBase64String(encryptedFile),
                        EncryptedKey = Convert.ToBase64String(encryptedKey),
                        IV = Convert.ToBase64String(aesIV),
                        FileName = file.FileName,
                        Signature = Convert.ToBase64String(signature),
                        PublicKey = Convert.ToBase64String(publicSigningKey)
                    };

                    Log.Information("Encrypted and signed file sent. Email: {Email}, File: {FileName}", request.LawyerEmail, file.FileName);
                    return Content(this.JsonSerializer(response), "application/json");
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Error during encryption/signing for file {FileName}", file.FileName);
                    return BadRequest("Encryption failed.");
                }
            }

            var contentType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
            Log.Information("Plain file downloaded. Email: {Email}, Code: {Code}, File: {FileName}", request.LawyerEmail, request.AccessCode, file.FileName);
            return PhysicalFile(filePath, contentType, file.FileName);
        }

        private byte[] EncryptionHelper(byte[] fileBytes, byte[] publicKeyBytes, out byte[] encryptedKey, out byte[] aesIV)
        {
            // Generate AES key and IV
            using Aes aes = Aes.Create();
            aes.GenerateKey();
            aes.GenerateIV();
            aesIV = aes.IV;

            // Encrypt the file with AES
            byte[] encryptedFile;
            using (var ms = new MemoryStream())
            {
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(fileBytes, 0, fileBytes.Length);
                    cs.FlushFinalBlock();
                }
                encryptedFile = ms.ToArray();
            }

            // Encrypt the AES key with RSA
            using RSA rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKeyBytes, out _);
            encryptedKey = rsa.Encrypt(aes.Key, RSAEncryptionPadding.OaepSHA256);

            return encryptedFile;
        }

        private string JsonSerializer(object obj)
        {
            return System.Text.Json.JsonSerializer.Serialize(obj);
        }


        public IActionResult Error(string message)
        {
            ViewBag.ErrorMessage = message;
            return View();
        }
    }
}
using System.Security.Cryptography;
using System.Text;

namespace SecureFileExchange.Store
{
    public class FileHasher
    {
        public static string ComputeSHA256Hash(Stream fileStream)
        {
            using (var sha256 = SHA256.Create())
            {
                var hashBytes = sha256.ComputeHash(fileStream);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
            }
        }

        public static bool IsDocxFile(IFormFile file)
        {
            if (file == null || file.Length < 4)
                return false;

            try
            {
                using (var stream = file.OpenReadStream())
                {
                    byte[] header = new byte[4];
                    stream.Read(header, 0, 4);

                    // Check for ZIP file magic number
                    return header[0] == 0x50 && header[1] == 0x4B &&
                           (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07) &&
                           (header[3] == 0x04 || header[3] == 0x06 || header[3] == 0x08);
                }
            }
            catch
            {
                return false;
            }
        }
    }
}
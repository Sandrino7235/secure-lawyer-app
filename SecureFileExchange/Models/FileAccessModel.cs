namespace SecureFileExchange.Models
{
    public class FileAccessModel
    {
        public string FileName { get; set; }
        public string UploadedBy { get; set; }
        public string LawyerEmail { get; set; }
        public string AccessCode { get; set; }
        public string FileHash { get; set; }
        public string PublicKey { get; set; }
    }
}
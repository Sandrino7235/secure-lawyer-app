using System.ComponentModel.DataAnnotations;

namespace SecureFileExchange.Models
{
    public class FileUploadModel
    {
        [Required]
        public IFormFile File { get; set; }

        [Required]
        [EmailAddress]
        public string LawyerEmail { get; set; }
    }
}

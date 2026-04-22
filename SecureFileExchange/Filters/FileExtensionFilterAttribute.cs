using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc;

namespace SecureFileExchange.Filters;

public class FileExtensionFilterAttribute : ActionFilterAttribute
{

    // Define the file headers for each of the supported extensions
    private readonly Dictionary<string, byte[]> extToHeaderMap = new()
        {
            { ".docx", new byte[] { 0x50, 0x4B, 0x03, 0x04 } } // ZIP header used by DOCX files
        };

    private readonly string[] _allowedExtensions;

    public FileExtensionFilterAttribute(string[] allowedExtensions)
    {
        _allowedExtensions = allowedExtensions;
    }
    public override void OnActionExecuting(ActionExecutingContext context)
    {
        var files = context.HttpContext.Request.Form.Files;
        foreach (var file in files)
        {
            var extension = Path.GetExtension(file.FileName).ToLower();

            // Extension check
            if (!_allowedExtensions.Contains(extension))
            {
                context.Result = new RedirectToActionResult(
                    "Error",
                    "FileUpload",
                    new { message = $"File extension {extension} is not allowed." });
                return;
            }

            // Header check
            using var reader = new BinaryReader(file.OpenReadStream());
            var correctHeader = extToHeaderMap[extension];
            var fileHeader = reader.ReadBytes(correctHeader.Length);
            if (!fileHeader.SequenceEqual(correctHeader))
            {
                context.Result = new RedirectToActionResult(
                    "Error",
                    "FileUpload",
                    new { message = $"File content does not match extension {extension}." });
                return;
            }
        }
        base.OnActionExecuting(context);
    }
}
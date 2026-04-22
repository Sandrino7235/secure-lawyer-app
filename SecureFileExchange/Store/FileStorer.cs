using System.IO;
using SecureFileExchange.Models;

namespace SecureFileExchange.Store
{
    public static class FileStorer
    {
        public static List<FileAccessModel> FileAccess { get; } = new List<FileAccessModel>();
    }
}
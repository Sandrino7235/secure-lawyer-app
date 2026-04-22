using System;
using System.IO;

namespace SecureFileExchange.Logging
{
    public static class AccessLogger
    {
        private static readonly string logPath = Path.Combine("Logs", "access-log.txt");

        public static void Log(string user, string ip, string fileCode)
        {
            string entry = $"{DateTime.UtcNow:u} | User: {user} | IP: {ip} | Code: {fileCode}";
            Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);
            File.AppendAllText(logPath, entry + Environment.NewLine);
        }
    }
}
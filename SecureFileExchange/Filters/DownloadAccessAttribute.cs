using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using SecureFileExchange.Models;
using SecureFileExchange.Store;

namespace SecureFileExchange.Filters
{
    public class DownloadAccessAttribute : Attribute, IActionFilter
    {
        private readonly string _allowedLawyerEmail = "gawdenzbilocca@gmail.com";

        public void OnActionExecuting(ActionExecutingContext context)
        {
            FileAccessModel request = null;
            foreach (var arg in context.ActionArguments.Values)
            {
                if (arg is FileAccessModel fileAccessModel)
                {
                    request = fileAccessModel;
                    break;
                }
            }

            if (request == null || string.IsNullOrEmpty(request.LawyerEmail) || string.IsNullOrEmpty(request.AccessCode) || string.IsNullOrEmpty(request.PublicKey))
            {
                context.Result = new BadRequestObjectResult("Invalid request: LawyerEmail, AccessCode, and PublicKey are required.");
                return;
            }

            if (!string.Equals(request.LawyerEmail, _allowedLawyerEmail, StringComparison.OrdinalIgnoreCase))
            {
                context.Result = new UnauthorizedObjectResult("Unauthorized: Invalid lawyer email.");
                return;
            }

            var match = FileStorer.FileAccess.Any(f =>
                f.LawyerEmail == request.LawyerEmail && f.AccessCode == request.AccessCode);

            if (!match)
            {
                context.Result = new UnauthorizedObjectResult("Unauthorized: Invalid email or access code.");
            }
        }

        public void OnActionExecuted(ActionExecutedContext context)
        {
        }
    }
}
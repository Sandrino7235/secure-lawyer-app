using Microsoft.AspNetCore.Mvc;
using System.Collections.Generic;
using System.Linq;

namespace SecureFileExchange.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class TestController : ControllerBase
    {
        // Dummy accounts for testing (in-memory, no database)
        private readonly List<(string Username, string Password)> _dummyAccounts = new()
        {
            ("user1@example.com", "Password123!"),
            ("user2@example.com", "SecurePass456@"),
            ("admin@example.com", "AdminPass789#")
        };

        [HttpPost("Login")]
        public IActionResult Login([FromBody] LoginModel model)
        {
            if (model == null || string.IsNullOrEmpty(model.Username) || string.IsNullOrEmpty(model.Password))
            {
                return BadRequest("Username and password are required.");
            }

            // Check if credentials match any dummy account
            bool isAuthenticated = _dummyAccounts.Any(account =>
                account.Username.Equals(model.Username, StringComparison.OrdinalIgnoreCase) &&
                account.Password == model.Password);

            if (isAuthenticated)
            {
                return Ok("Authentication successful.");
            }

            return Unauthorized("Invalid username or password.");
        }
    }

    public class LoginModel
    {
        public string Username { get; set; }
        public string Password { get; set; }
    }
}
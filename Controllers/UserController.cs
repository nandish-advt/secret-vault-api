using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace Backend.Controllers;

// [Authorize] // Uncomment when auth is enabled
[ApiController]
[Route("api/[controller]")]
public class UserController : ControllerBase
{
    private readonly ILogger<UserController> _logger;

    public UserController(ILogger<UserController> logger)
    {
        _logger = logger;
    }

    [HttpGet("profile")]
    public IActionResult GetProfile()
    {
        try
        {
            var user = GetUserInfo();

            _logger.LogInformation("👤 User profile requested: {Email}", user.Email);

            return Ok(user);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "❌ Error getting user profile");
            return StatusCode(500, new { message = "Error getting user profile" });
        }
    }

    [HttpGet("claims")]
    public IActionResult GetClaims()
    {
        try
        {
            var claims = User.Claims.Select(c => new
            {
                Type = c.Type,
                Value = c.Value
            }).ToList();

            return Ok(new
            {
                isAuthenticated = User.Identity?.IsAuthenticated ?? false,
                authenticationType = User.Identity?.AuthenticationType,
                claims = claims
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "❌ Error getting user claims");
            return StatusCode(500, new { message = "Error getting user claims" });
        }
    }

    private UserProfile GetUserInfo()
    {
        // Check if user is authenticated
        if (User.Identity?.IsAuthenticated == true)
        {
            var name = User.FindFirst(ClaimTypes.Name)?.Value
                ?? User.FindFirst("name")?.Value
                ?? User.FindFirst("preferred_username")?.Value
                ?? "Unknown User";

            var email = User.FindFirst(ClaimTypes.Email)?.Value
                ?? User.FindFirst("emails")?.Value
                ?? User.FindFirst("preferred_username")?.Value
                ?? "unknown@example.com";

            var roles = User.FindAll(ClaimTypes.Role)
                .Select(c => c.Value)
                .ToList();

            var role = roles.FirstOrDefault() ?? "User";

            var objectId = User.FindFirst("http://schemas.microsoft.com/identity/claims/objectidentifier")?.Value
                ?? User.FindFirst("oid")?.Value;

            return new UserProfile
            {
                Name = name,
                Email = email,
                Role = role,
                Roles = roles,
                ObjectId = objectId,
                IsAuthenticated = true,
                IsDevelopment = false
            };
        }
        else
        {
            // Development mode - not authenticated
            return new UserProfile
            {
                Name = "Developer",
                Email = "developer@local.dev",
                Role = "Developer",
                Roles = new List<string> { "Developer" },
                ObjectId = null,
                IsAuthenticated = false,
                IsDevelopment = true
            };
        }
    }
}

public class UserProfile
{
    public string Name { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public List<string> Roles { get; set; } = new();
    public string? ObjectId { get; set; }
    public bool IsAuthenticated { get; set; }
    public bool IsDevelopment { get; set; }
}
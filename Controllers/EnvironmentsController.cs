using Backend.Services;
using Microsoft.AspNetCore.Mvc;

namespace Backend.Controllers;

// [Authorize] // Uncomment when auth is enabled
[ApiController]
[Route("api/[controller]")]
public class EnvironmentsController : ControllerBase
{
    private readonly IKeyVaultService _keyVaultService;
    private readonly ILogger<EnvironmentsController> _logger;

    public EnvironmentsController(
        IKeyVaultService keyVaultService,
        ILogger<EnvironmentsController> logger)
    {
        _keyVaultService = keyVaultService;
        _logger = logger;
    }

    [HttpGet]
    public IActionResult GetEnvironments()
    {
        try
        {
            _logger.LogInformation("Getting available environments");

            var environments = _keyVaultService.GetAvailableEnvironments();

            return Ok(environments);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting environments");
            return StatusCode(500, new { message = "Error getting environments", error = ex.Message });
        }
    }
}
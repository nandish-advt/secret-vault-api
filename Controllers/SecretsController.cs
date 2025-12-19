using Azure.Security.KeyVault.Secrets;
using Backend.Models;
using Backend.Services;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace Backend.Controllers;

// [Authorize] // Uncomment when auth is enabled
[ApiController]
[Route("api/[controller]")]
public class SecretsController : ControllerBase
{
    private readonly IKeyVaultService _keyVaultService;
    private readonly IAuditService _auditService;
    private readonly ILogger<SecretsController> _logger;

    public SecretsController(
        IKeyVaultService keyVaultService,
        IAuditService auditService,
        ILogger<SecretsController> logger)
    {
        _keyVaultService = keyVaultService;
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Retrieves a list of all secret names from the specified environment in Azure Key Vault.
    /// </summary>
    /// <remarks>This method retrieves the names of all secrets stored in the Azure Key Vault for the
    /// specified environment. It also logs the action for auditing purposes and handles errors such as missing
    /// environments or unexpected exceptions.</remarks>
    /// <param name="env">The environment from which to retrieve secrets. Defaults to "prod" if not specified.</param>
    /// <returns>An <see cref="IActionResult"/> containing a list of secret names if successful, a 404 response if the specified
    /// environment is not found, or a 500 response in case of an error.</returns>
    [HttpGet]
    public async Task<IActionResult> GetAllSecrets([FromQuery] string env = "prod")
    {
        try
        {
            _logger.LogInformation("Listing all secrets from environment: {Environment}", env);

            var secretClient = _keyVaultService.GetSecretClient(env);
            var secretNames = new List<string>();

            await foreach (var secretProperty in secretClient.GetPropertiesOfSecretsAsync())
            {
                secretNames.Add(secretProperty.Name);
            }

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "ListSecrets",
                SecretName = $"Environment: {env}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                IPAddress = GetClientIpAddress()
            });

            return Ok(secretNames);
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error listing secrets from environment: {Environment}", env);
            return StatusCode(500, new { message = "Error retrieving secrets", error = ex.Message });
        }
    }

    [HttpGet("{name}")]
    public async Task<IActionResult> GetSecret(string name, [FromQuery] string env = "prod")
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("Retrieving secret: {SecretName} from environment: {Environment}", sanitizedName, env);

            var secretClient = _keyVaultService.GetSecretClient(env);
            var secret = await secretClient.GetSecretAsync(sanitizedName);

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "ReadSecret",
                SecretName = $"{env}/{sanitizedName}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                IPAddress = GetClientIpAddress()
            });

            return Ok(new SecretResponse
            {
                Name = secret.Value.Name,
                Value = secret.Value.Value,
                UpdatedOn = secret.Value.Properties.UpdatedOn
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogWarning("Secret not found: {SecretName} in environment: {Environment}", name, env);
            return NotFound(new { message = $"Secret '{name}' not found in environment '{env}'" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving secret: {SecretName} from environment: {Environment}", name, env);
            return StatusCode(500, new { message = "Error retrieving secret", error = ex.Message });
        }
    }

    [HttpPost]
    public async Task<IActionResult> CreateOrUpdateSecret([FromBody] SecretRequest request, [FromQuery] string env = "prod")
    {
        if (string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.Value))
        {
            return BadRequest(new { message = "Name and Value are required" });
        }

        var originalName = request.Name;
        var sanitizedName = SanitizeSecretName(request.Name);

        if (string.IsNullOrWhiteSpace(sanitizedName))
        {
            return BadRequest(new
            {
                message = "Invalid secret name",
                originalName = originalName,
                error = "Secret name must contain at least one alphanumeric character"
            });
        }

        try
        {
            _logger.LogInformation("Creating/updating secret: {SecretName} in environment: {Environment}", sanitizedName, env);

            var secretClient = _keyVaultService.GetSecretClient(env);

            string? oldValue = null;
            string action = "CreateSecret";

            try
            {
                await secretClient.GetSecretAsync(sanitizedName);
                oldValue = "***REDACTED***";
                action = "UpdateSecret";
            }
            catch (Azure.RequestFailedException ex) when (ex.Status == 404)
            {
                // Secret doesn't exist
            }

            var secret = new KeyVaultSecret(sanitizedName, request.Value);
            var response = await secretClient.SetSecretAsync(secret);

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = action,
                SecretName = $"{env}/{sanitizedName}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                OldValue = oldValue,
                NewValue = "***REDACTED***",
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                message = $"Secret {(action == "CreateSecret" ? "created" : "updated")} successfully",
                name = sanitizedName,
                environment = env,
                nameWasSanitized = sanitizedName != originalName,
                originalName = sanitizedName != originalName ? originalName : null
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex)
        {
            _logger.LogError(ex, "Key Vault error: {Status} - {Message}", ex.Status, ex.Message);
            return StatusCode(500, new
            {
                message = "Error updating secret",
                error = ex.Message,
                statusCode = ex.Status
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating/updating secret: {SecretName} in environment: {Environment}", sanitizedName, env);
            return StatusCode(500, new
            {
                message = "Error updating secret",
                error = ex.Message
            });
        }
    }

    [HttpDelete("{name}")]
    public async Task<IActionResult> DeleteSecret(string name, [FromQuery] string env = "prod")
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("Deleting secret: {SecretName} from environment: {Environment}", sanitizedName, env);

            var secretClient = _keyVaultService.GetSecretClient(env);

            try
            {
                await secretClient.GetSecretAsync(sanitizedName);
            }
            catch (Azure.RequestFailedException ex) when (ex.Status == 404)
            {
                _logger.LogWarning("Secret not found: {SecretName} in environment: {Environment}", sanitizedName, env);
                return NotFound(new { message = $"Secret '{sanitizedName}' not found in environment '{env}'" });
            }

            var operation = await secretClient.StartDeleteSecretAsync(sanitizedName);
            await operation.WaitForCompletionAsync();

            _logger.LogInformation("Secret deleted successfully: {SecretName} from environment: {Environment}", sanitizedName, env);

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "DeleteSecret",
                SecretName = $"{env}/{sanitizedName}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                OldValue = "***REDACTED***",
                NewValue = null,
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                message = "Secret deleted successfully",
                name = sanitizedName,
                environment = env,
                note = "Secret has been soft-deleted and can be recovered within the retention period"
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex)
        {
            _logger.LogError(ex, "Azure Key Vault error: {StatusCode} - {Message}", ex.Status, ex.Message);
            return StatusCode(ex.Status, new
            {
                message = "Error deleting secret",
                error = ex.Message,
                statusCode = ex.Status
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting secret: {SecretName} from environment: {Environment}", name, env);
            return StatusCode(500, new
            {
                message = "Error deleting secret",
                error = ex.Message
            });
        }
    }

    [HttpGet("{name}/versions")]
    public async Task<IActionResult> GetSecretVersions(string name, [FromQuery] string env = "prod")
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("📜 Getting versions for secret: {SecretName} from environment: {Environment}", sanitizedName, env);

            var secretClient = _keyVaultService.GetSecretClient(env);

            var versions = new List<SecretVersionInfo>();

            await foreach (var secretProperty in secretClient.GetPropertiesOfSecretVersionsAsync(sanitizedName))
            {
                versions.Add(new SecretVersionInfo
                {
                    Version = secretProperty.Version,
                    Enabled = secretProperty.Enabled ?? true,
                    CreatedOn = secretProperty.CreatedOn?.UtcDateTime,
                    UpdatedOn = secretProperty.UpdatedOn?.UtcDateTime,
                    ExpiresOn = secretProperty.ExpiresOn?.UtcDateTime,
                    NotBefore = secretProperty.NotBefore?.UtcDateTime,
                    ContentType = secretProperty.ContentType,
                    Tags = secretProperty.Tags?.ToDictionary(kvp => kvp.Key, kvp => kvp.Value)
                });
            }

            // Sort by created date descending (newest first)
            versions = versions.OrderByDescending(v => v.CreatedOn).ToList();

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "ListSecretVersions",
                SecretName = $"{env}/{sanitizedName}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                secretName = sanitizedName,
                environment = env,
                totalVersions = versions.Count,
                versions = versions
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogWarning("Secret not found: {SecretName} in environment: {Environment}", name, env);
            return NotFound(new { message = $"Secret '{name}' not found in environment '{env}'" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting secret versions: {SecretName} from environment: {Environment}", name, env);
            return StatusCode(500, new { message = "Error retrieving secret versions", error = ex.Message });
        }
    }

    [HttpGet("{name}/versions/{version}")]
    public async Task<IActionResult> GetSecretVersion(string name, string version, [FromQuery] string env = "prod")
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("📜 Retrieving secret version: {SecretName}/{Version} from environment: {Environment}",
                sanitizedName, version, env);

            var secretClient = _keyVaultService.GetSecretClient(env);

            // Get specific version
            var secret = await secretClient.GetSecretAsync(sanitizedName, version);

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "ReadSecretVersion",
                SecretName = $"{env}/{sanitizedName}/v{version}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                IPAddress = GetClientIpAddress()
            });

            return Ok(new SecretVersionDetail
            {
                Name = secret.Value.Name,
                Version = secret.Value.Properties.Version,
                Value = secret.Value.Value,
                Enabled = secret.Value.Properties.Enabled ?? true,
                CreatedOn = secret.Value.Properties.CreatedOn?.UtcDateTime,
                UpdatedOn = secret.Value.Properties.UpdatedOn?.UtcDateTime,
                ExpiresOn = secret.Value.Properties.ExpiresOn?.UtcDateTime,
                NotBefore = secret.Value.Properties.NotBefore?.UtcDateTime,
                ContentType = secret.Value.Properties.ContentType,
                Tags = secret.Value.Properties.Tags?.ToDictionary(kvp => kvp.Key, kvp => kvp.Value)
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogWarning("Secret version not found: {SecretName}/{Version} in environment: {Environment}",
                name, version, env);
            return NotFound(new { message = $"Secret version '{name}/{version}' not found in environment '{env}'" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving secret version: {SecretName}/{Version} from environment: {Environment}",
                name, version, env);
            return StatusCode(500, new { message = "Error retrieving secret version", error = ex.Message });
        }
    }

    [HttpPost("{name}/versions/{version}/restore")]
    public async Task<IActionResult> RestoreSecretVersion(string name, string version, [FromQuery] string env = "prod")
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("Restoring secret version: {SecretName}/{Version} in environment: {Environment}",
                sanitizedName, version, env);

            var secretClient = _keyVaultService.GetSecretClient(env);

            // Get the old version
            var oldVersionSecret = await secretClient.GetSecretAsync(sanitizedName, version);

            // Set it as the current version (creates a new version with the old value)
            var newSecret = new KeyVaultSecret(sanitizedName, oldVersionSecret.Value.Value);

            // Copy tags and content type if they exist
            if (oldVersionSecret.Value.Properties.ContentType != null)
            {
                newSecret.Properties.ContentType = oldVersionSecret.Value.Properties.ContentType;
            }

            if (oldVersionSecret.Value.Properties.Tags != null)
            {
                foreach (var tag in oldVersionSecret.Value.Properties.Tags)
                {
                    newSecret.Properties.Tags[tag.Key] = tag.Value;
                }
            }

            var response = await secretClient.SetSecretAsync(newSecret);

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "RestoreSecretVersion",
                SecretName = $"{env}/{sanitizedName}/v{version}→current",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                OldValue = "***REDACTED***",
                NewValue = "***REDACTED***",
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                message = "Secret version restored successfully",
                secretName = sanitizedName,
                restoredFromVersion = version,
                newVersion = response.Value.Properties.Version,
                environment = env
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found: {Environment}", env);
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogWarning("Secret version not found: {SecretName}/{Version} in environment: {Environment}",
                name, version, env);
            return NotFound(new { message = $"Secret version '{name}/{version}' not found" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error restoring secret version: {SecretName}/{Version} in environment: {Environment}",
                name, version, env);
            return StatusCode(500, new { message = "Error restoring secret version", error = ex.Message });
        }
    }

    [HttpGet("compare")]
    public async Task<IActionResult> CompareEnvironments([FromQuery] string env1, [FromQuery] string env2)
    {
        try
        {
            _logger.LogInformation("🔄 Comparing environments: {Env1} vs {Env2}", env1, env2);

            var client1 = _keyVaultService.GetSecretClient(env1);
            var client2 = _keyVaultService.GetSecretClient(env2);

            var secrets1 = new HashSet<string>();
            var secrets2 = new HashSet<string>();

            // Get secrets from environment 1
            await foreach (var secretProperty in client1.GetPropertiesOfSecretsAsync())
            {
                secrets1.Add(secretProperty.Name);
            }

            // Get secrets from environment 2
            await foreach (var secretProperty in client2.GetPropertiesOfSecretsAsync())
            {
                secrets2.Add(secretProperty.Name);
            }

            // Find differences
            var onlyInEnv1 = secrets1.Except(secrets2).OrderBy(s => s).ToList();
            var onlyInEnv2 = secrets2.Except(secrets1).OrderBy(s => s).ToList();
            var inBoth = secrets1.Intersect(secrets2).OrderBy(s => s).ToList();

            await _auditService.LogActionAsync(new AuditLog
            {
                Action = "CompareEnvironments",
                SecretName = $"{env1} vs {env2}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                environment1 = env1,
                environment2 = env2,
                totalInEnv1 = secrets1.Count,
                totalInEnv2 = secrets2.Count,
                onlyInEnv1 = onlyInEnv1,
                onlyInEnv2 = onlyInEnv2,
                inBoth = inBoth,
                summary = new
                {
                    onlyInEnv1Count = onlyInEnv1.Count,
                    onlyInEnv2Count = onlyInEnv2.Count,
                    inBothCount = inBoth.Count
                }
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found");
            return NotFound(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error comparing environments");
            return StatusCode(500, new { message = "Error comparing environments", error = ex.Message });
        }
    }

    [HttpPost("copy")]
    public async Task<IActionResult> CopySecret([FromBody] CopySecretRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.SecretName) ||
            string.IsNullOrWhiteSpace(request.SourceEnv) ||
            string.IsNullOrWhiteSpace(request.TargetEnv))
        {
            return BadRequest(new { message = "SecretName, SourceEnv, and TargetEnv are required" });
        }

        try
        {
            var sanitizedName = SanitizeSecretName(request.SecretName);

            _logger.LogInformation("Copying secret: {SecretName} from {SourceEnv} to {TargetEnv}",
                sanitizedName, request.SourceEnv, request.TargetEnv);

            var sourceClient = _keyVaultService.GetSecretClient(request.SourceEnv);
            var targetClient = _keyVaultService.GetSecretClient(request.TargetEnv);

            // Get secret from source
            var sourceSecret = await sourceClient.GetSecretAsync(sanitizedName);

            // Check if secret exists in target (for audit purposes)
            string? oldValue = null;
            string action = "CopySecret";

            try
            {
                await targetClient.GetSecretAsync(sanitizedName);
                oldValue = "***REDACTED***";
                action = "CopySecretOverwrite";
            }
            catch (Azure.RequestFailedException ex) when (ex.Status == 404)
            {
                // Secret doesn't exist in target
            }

            // Copy to target
            var newSecret = new KeyVaultSecret(sanitizedName, sourceSecret.Value.Value);

            // Copy tags if any
            if (sourceSecret.Value.Properties.Tags != null)
            {
                foreach (var tag in sourceSecret.Value.Properties.Tags)
                {
                    newSecret.Properties.Tags[tag.Key] = tag.Value;
                }
            }

            await targetClient.SetSecretAsync(newSecret);

            // Log to audit
            await _auditService.LogActionAsync(new AuditLog
            {
                Action = action,
                SecretName = $"{request.SourceEnv}/{sanitizedName} → {request.TargetEnv}/{sanitizedName}",
                UserEmail = GetUserEmail(),
                Timestamp = DateTime.UtcNow,
                OldValue = oldValue,
                NewValue = "***REDACTED***",
                IPAddress = GetClientIpAddress()
            });

            return Ok(new
            {
                message = "Secret copied successfully",
                secretName = sanitizedName,
                sourceEnvironment = request.SourceEnv,
                targetEnvironment = request.TargetEnv,
                wasOverwritten = oldValue != null
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found");
            return NotFound(new { message = ex.Message });
        }
        catch (Azure.RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogWarning("Secret not found in source environment");
            return NotFound(new { message = $"Secret '{request.SecretName}' not found in source environment '{request.SourceEnv}'" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error copying secret");
            return StatusCode(500, new { message = "Error copying secret", error = ex.Message });
        }
    }

    [HttpPost("copy-multiple")]
    public async Task<IActionResult> CopyMultipleSecrets([FromBody] CopyMultipleSecretsRequest request)
    {
        if (request.SecretNames == null || !request.SecretNames.Any() ||
            string.IsNullOrWhiteSpace(request.SourceEnv) ||
            string.IsNullOrWhiteSpace(request.TargetEnv))
        {
            return BadRequest(new { message = "SecretNames, SourceEnv, and TargetEnv are required" });
        }

        try
        {
            _logger.LogInformation("Copying {Count} secrets from {SourceEnv} to {TargetEnv}",
                request.SecretNames.Count, request.SourceEnv, request.TargetEnv);

            var sourceClient = _keyVaultService.GetSecretClient(request.SourceEnv);
            var targetClient = _keyVaultService.GetSecretClient(request.TargetEnv);

            var results = new List<SecretCopyResult>();

            foreach (var secretName in request.SecretNames)
            {
                var sanitizedName = SanitizeSecretName(secretName);
                var result = new SecretCopyResult { SecretName = sanitizedName };

                try
                {
                    // Get secret from source
                    var sourceSecret = await sourceClient.GetSecretAsync(sanitizedName);

                    // Check if exists in target
                    bool existed = false;
                    try
                    {
                        await targetClient.GetSecretAsync(sanitizedName);
                        existed = true;
                    }
                    catch (Azure.RequestFailedException ex) when (ex.Status == 404)
                    {
                        // Doesn't exist
                    }

                    // Copy to target
                    var newSecret = new KeyVaultSecret(sanitizedName, sourceSecret.Value.Value);

                    if (sourceSecret.Value.Properties.Tags != null)
                    {
                        foreach (var tag in sourceSecret.Value.Properties.Tags)
                        {
                            newSecret.Properties.Tags[tag.Key] = tag.Value;
                        }
                    }

                    await targetClient.SetSecretAsync(newSecret);

                    result.Success = true;
                    result.WasOverwritten = existed;
                    result.Message = existed ? "Secret overwritten" : "Secret copied";

                    // Log to audit
                    await _auditService.LogActionAsync(new AuditLog
                    {
                        Action = existed ? "CopySecretOverwrite" : "CopySecret",
                        SecretName = $"{request.SourceEnv}/{sanitizedName} → {request.TargetEnv}/{sanitizedName}",
                        UserEmail = GetUserEmail(),
                        Timestamp = DateTime.UtcNow,
                        OldValue = existed ? "***REDACTED***" : null,
                        NewValue = "***REDACTED***",
                        IPAddress = GetClientIpAddress()
                    });
                }
                catch (Azure.RequestFailedException ex) when (ex.Status == 404)
                {
                    result.Success = false;
                    result.Message = "Secret not found in source environment";
                    _logger.LogWarning("Secret not found: {SecretName}", sanitizedName);
                }
                catch (Exception ex)
                {
                    result.Success = false;
                    result.Message = ex.Message;
                    _logger.LogError(ex, "Error copying secret: {SecretName}", sanitizedName);
                }

                results.Add(result);
            }

            var successCount = results.Count(r => r.Success);
            var failureCount = results.Count(r => !r.Success);

            return Ok(new
            {
                sourceEnvironment = request.SourceEnv,
                targetEnvironment = request.TargetEnv,
                totalRequested = request.SecretNames.Count,
                successCount,
                failureCount,
                results
            });
        }
        catch (KeyNotFoundException ex)
        {
            _logger.LogError(ex, "Environment not found");
            return NotFound(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error copying multiple secrets");
            return StatusCode(500, new { message = "Error copying secrets", error = ex.Message });
        }
    }

    [HttpGet("audit")]
    public async Task<IActionResult> GetAuditLogs([FromQuery] int page = 1, [FromQuery] int pageSize = 20)
    {
        try
        {
            _logger.LogInformation("Getting audit logs - Page: {Page}, PageSize: {PageSize}", page, pageSize);

            var (logs, totalCount) = await _auditService.GetAuditLogsAsync(page, pageSize);
            var totalPages = (int)Math.Ceiling((double)totalCount / pageSize);

            return Ok(new
            {
                page,
                pageSize,
                totalCount,
                totalPages,
                data = logs
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting audit logs");
            return StatusCode(500, new { message = "Error retrieving audit logs", error = ex.Message });
        }
    }

    [HttpGet("audit/secret/{name}")]
    public async Task<IActionResult> GetSecretAuditLogs(string name, [FromQuery] int limit = 10)
    {
        try
        {
            name = Uri.UnescapeDataString(name);
            var sanitizedName = SanitizeSecretName(name);

            _logger.LogInformation("Getting audit logs for secret: {SecretName}", sanitizedName);

            var logs = await _auditService.GetAuditLogsBySecretAsync(sanitizedName, limit);

            return Ok(logs);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting audit logs for secret: {SecretName}", name);
            return StatusCode(500, new { message = "Error retrieving audit logs", error = ex.Message });
        }
    }

    [HttpGet("audit/count")]
    public async Task<IActionResult> GetAuditCount()
    {
        try
        {
            var count = await _auditService.GetTotalAuditCountAsync();

            return Ok(new { totalCount = count });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting audit count");
            return StatusCode(500, new { message = "Error getting audit count", error = ex.Message });
        }
    }

    private string SanitizeSecretName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return string.Empty;

        name = name.Replace(' ', '-').Replace('_', '-');
        name = System.Text.RegularExpressions.Regex.Replace(name, @"[^a-zA-Z0-9-]", "");
        name = System.Text.RegularExpressions.Regex.Replace(name, @"-+", "-");
        name = name.Trim('-');

        if (name.Length > 127)
            name = name.Substring(0, 127).TrimEnd('-');

        return name;
    }

    private string GetUserEmail()
    {
        return User?.FindFirst(ClaimTypes.Email)?.Value
            ?? User?.FindFirst("preferred_username")?.Value
            ?? "developer@local.dev";
    }

    private string GetClientIpAddress()
    {
        return HttpContext.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
    }
}
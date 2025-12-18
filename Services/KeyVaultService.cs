using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Backend.Models;
using Microsoft.Extensions.Configuration;

namespace Backend.Services;

public class KeyVaultService : IKeyVaultService
{
    private readonly Dictionary<string, SecretClient> _clients = new();
    private readonly List<KeyVaultEnvironment> _environments = new();
    private readonly ILogger<KeyVaultService> _logger;

    public KeyVaultService(IConfiguration configuration, ILogger<KeyVaultService> logger)
    {
        _logger = logger;
        LoadEnvironments(configuration);
    }

    private void LoadEnvironments(IConfiguration configuration)
    {
        var environmentsConfig = configuration.GetSection("KeyVault:Environments");

        foreach (var env in environmentsConfig.GetChildren())
        {
            var environment = new KeyVaultEnvironment
            {
                Id = env.Key,
                Name = env["Name"] ?? env.Key,
                KeyVaultUrl = env["VaultUrl"] ?? string.Empty,
                Description = env["Description"] ?? string.Empty,
                Color = env["Color"] ?? "#1890ff"
            };

            if (!string.IsNullOrEmpty(environment.KeyVaultUrl))
            {
                _environments.Add(environment);

                // Pre-create client for this environment
                try
                {
                    var credential = new DefaultAzureCredential();
                    var client = new SecretClient(new Uri(environment.KeyVaultUrl), credential);
                    _clients[environment.Id] = client;

                    _logger.LogInformation($"✅ Initialized Key Vault client for {environment.Name}: {environment.KeyVaultUrl}");
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, $"❌ Failed to initialize Key Vault client for {environment.Name}");
                }
            }
        }

        _logger.LogInformation($"📋 Loaded {_environments.Count} Key Vault environments");
    }

    public SecretClient GetSecretClient(string environmentId)
    {
        if (_clients.TryGetValue(environmentId, out var client))
        {
            return client;
        }

        throw new KeyNotFoundException($"Environment '{environmentId}' not found or not configured");
    }

    public IEnumerable<KeyVaultEnvironment> GetAvailableEnvironments()
    {
        return _environments;
    }
}
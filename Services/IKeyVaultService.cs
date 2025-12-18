using Azure.Security.KeyVault.Secrets;
using Backend.Models;

namespace Backend.Services;

public interface IKeyVaultService
{
    SecretClient GetSecretClient(string environmentId);
    IEnumerable<KeyVaultEnvironment> GetAvailableEnvironments();
}
namespace Backend.Models;

public class CopySecretRequest
{
    public string SecretName { get; set; } = string.Empty;
    public string SourceEnv { get; set; } = string.Empty;
    public string TargetEnv { get; set; } = string.Empty;
}

public class CopyMultipleSecretsRequest
{
    public List<string> SecretNames { get; set; } = new();
    public string SourceEnv { get; set; } = string.Empty;
    public string TargetEnv { get; set; } = string.Empty;
}

public class SecretCopyResult
{
    public string SecretName { get; set; } = string.Empty;
    public bool Success { get; set; }
    public bool WasOverwritten { get; set; }
    public string Message { get; set; } = string.Empty;
}
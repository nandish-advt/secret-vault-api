namespace Backend.Models;

public class SecretVersionInfo
{
    public string Version { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public DateTime? CreatedOn { get; set; }
    public DateTime? UpdatedOn { get; set; }
    public DateTime? ExpiresOn { get; set; }
    public DateTime? NotBefore { get; set; }
    public string? ContentType { get; set; }
    public Dictionary<string, string>? Tags { get; set; }
}

public class SecretVersionDetail : SecretVersionInfo
{
    public string Name { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}
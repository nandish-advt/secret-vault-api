using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Backend.Data;
using Backend.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.SqlClient;
using Microsoft.Identity.Web;
using Microsoft.OpenApi.Models;
using System.Data;

var builder = WebApplication.CreateBuilder(args);

// Get current environment
var environment = builder.Environment;

Console.WriteLine($"Running in {environment.EnvironmentName} environment");

// COMMENT OUT AUTHENTICATION (Temporarily)
// Add Azure AD authentication
//builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
//    .AddMicrosoftIdentityWebApi(builder.Configuration.GetSection("AzureAd"));
//builder.Services.AddAuthorization();

// Add Key Vault client
builder.Services.AddSingleton(sp =>
{
    var keyVaultUrl = builder.Configuration["KeyVault:VaultUrl"];
    Console.WriteLine($"Using Key Vault: {keyVaultUrl}");

    // Use Azure CLI credential explicitly
    //var credential = new AzureCliCredential();

    return new SecretClient(new Uri(keyVaultUrl!), new DefaultAzureCredential());
});

//Register KeyVaultService (manages multiple Key Vaults)
builder.Services.AddSingleton<IKeyVaultService, KeyVaultService>();

// Add SQL Connection for Dapper
builder.Services.AddScoped<IDbConnection>(sp =>
{
    var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
    var dbName = new SqlConnectionStringBuilder(connectionString).InitialCatalog;
    Console.WriteLine($"Using Database: {dbName}");
    return new SqlConnection(connectionString);
});

// Add audit service
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = $"Key Vault Manager API - {environment.EnvironmentName}",
        Version = "v1",
        Description = $@"
Running in *{environment.EnvironmentName}* environment.
API for managing Azure Key Vault secrets.
* *Secret Naming:**
-Valid: letters,
        numbers,
        hyphens
- Spaces are auto - converted to hyphens
- Example: 'my secret' becomes 'my-secret'
"
    });
});

// CORS
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        // Get allowed origins from config
        var origins = builder.Configuration.GetSection("AllowedOrigins").Get<string[]>()
            ?? Array.Empty<string>();
        policy.WithOrigins(origins)
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});


var app = builder.Build();

// Initialize database on startup
using (var scope = app.Services.CreateScope())
{
    var connection = scope.ServiceProvider.GetRequiredService<IDbConnection>();
    DatabaseInitializer.Initialize(connection);
    Console.WriteLine("Database initialized successfully");
}

app.UseSwagger();
app.UseSwaggerUI(options =>
{
    options.SwaggerEndpoint("/swagger/v1/swagger.json", $"Key Vault Manager API - {environment.EnvironmentName}");
    options.RoutePrefix = "swagger";
    options.DocumentTitle = $"API Docs - {environment.EnvironmentName}";
});

app.UseCors("AllowFrontend");

//COMMENT OUT AUTHENTICATION (Temporarily)
//app.UseAuthentication();
//app.UseAuthorization();

app.MapControllers();

app.MapGet("/health", () => Results.Json(new
{
    status = "healthy",
    timestamp = DateTime.UtcNow
}));

// Environment-specific startup message
Console.WriteLine($"Application started in {environment.EnvironmentName} mode");
Console.WriteLine($"URL: {builder.Configuration["ApplicationUrl"] ?? "http://localhost:3000"}");

app.Run();
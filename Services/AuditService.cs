using Dapper;
using Backend.Models;
using System.Data;

namespace Backend.Services;

public interface IAuditService
{
    Task<int> LogActionAsync(AuditLog auditLog);

    Task<(IEnumerable<AuditLog> logs, int totalCount)> GetAuditLogsAsync(int page, int pageSize);

    Task<IEnumerable<AuditLog>> GetAuditLogsBySecretAsync(string secretName, int limit = 10);

    Task<int> GetTotalAuditCountAsync();
}

public class AuditService : IAuditService
{
    private readonly IDbConnection _connection;
    private readonly ILogger<AuditService> _logger;

    public AuditService(IDbConnection connection, ILogger<AuditService> logger)
    {
        _connection = connection;
        _logger = logger;
    }

    public async Task<int> LogActionAsync(AuditLog auditLog)
    {
        try
        {
            const string sql = @"
                INSERT INTO AuditLogs (Action, SecretName, UserEmail, Timestamp, OldValue, NewValue, IPAddress)
                VALUES (@Action, @SecretName, @UserEmail, @Timestamp, @OldValue, @NewValue, @IPAddress);
                SELECT CAST(SCOPE_IDENTITY() as int);";

            var id = await _connection.ExecuteScalarAsync<int>(sql, auditLog);

            _logger.LogInformation("Audit log created: {Action} - {SecretName}", auditLog.Action, auditLog.SecretName);

            return id;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating audit log");
            throw;
        }
    }

    public async Task<(IEnumerable<AuditLog> logs, int totalCount)> GetAuditLogsAsync(int page, int pageSize)
    {
        try
        {
            // Get total count
            const string countSql = "SELECT COUNT(*) FROM AuditLogs";
            var totalCount = await _connection.ExecuteScalarAsync<int>(countSql);

            // Get paginated logs
            const string sql = @"
                SELECT * FROM AuditLogs
                ORDER BY Timestamp DESC
                OFFSET @Offset ROWS
                FETCH NEXT @PageSize ROWS ONLY";

            var offset = (page - 1) * pageSize;
            var logs = await _connection.QueryAsync<AuditLog>(sql, new { Offset = offset, PageSize = pageSize });

            return (logs, totalCount);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting audit logs");
            throw;
        }
    }

    public async Task<IEnumerable<AuditLog>> GetAuditLogsBySecretAsync(string secretName, int limit = 10)
    {
        try
        {
            const string sql = @"
                SELECT TOP (@Limit) * FROM AuditLogs
                WHERE SecretName = @SecretName
                ORDER BY Timestamp DESC";

            var logs = await _connection.QueryAsync<AuditLog>(sql, new { SecretName = secretName, Limit = limit });

            return logs;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting audit logs for secret: {SecretName}", secretName);
            throw;
        }
    }

    public async Task<int> GetTotalAuditCountAsync()
    {
        try
        {
            const string sql = "SELECT COUNT(*) FROM AuditLogs";
            var count = await _connection.ExecuteScalarAsync<int>(sql);

            return count;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting total audit count");
            throw;
        }
    }
}
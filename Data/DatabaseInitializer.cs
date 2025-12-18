using Dapper;
using System.Data;

namespace Backend.Data;

public static class DatabaseInitializer
{
    public static void Initialize(IDbConnection connection)
    {
        var createTableSql = @"
            IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'AuditLogs')
            BEGIN
                CREATE TABLE AuditLogs (
                    Id INT IDENTITY(1,1) PRIMARY KEY,
                    SecretName NVARCHAR(255) NOT NULL,
                    Action NVARCHAR(50) NOT NULL,
                    UserEmail NVARCHAR(255) NOT NULL,
                    Timestamp DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
                    OldValue NVARCHAR(MAX) NULL,
                    NewValue NVARCHAR(MAX) NULL,
                    IPAddress NVARCHAR(50) NOT NULL
                );

                CREATE INDEX IX_AuditLogs_Timestamp ON AuditLogs(Timestamp DESC);
                CREATE INDEX IX_AuditLogs_SecretName ON AuditLogs(SecretName);
                CREATE INDEX IX_AuditLogs_UserEmail ON AuditLogs(UserEmail);
                CREATE INDEX IX_AuditLogs_Action ON AuditLogs(Action);
            END
        ";

        try
        {
            connection.Execute(createTableSql);
            Console.WriteLine("Database initialized successfully");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database initialization warning: {ex.Message}");
        }
    }
}
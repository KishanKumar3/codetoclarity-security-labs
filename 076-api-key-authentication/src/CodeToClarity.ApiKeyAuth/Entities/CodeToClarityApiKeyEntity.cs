using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace CodeToClarity.Entities;

[Table("api_keys")]
public sealed class CodeToClarityApiKeyEntity
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(16)]
    public string KeyPrefix { get; set; } = string.Empty;

    [Required]
    [MaxLength(64)]
    public string HashedSecret { get; set; } = string.Empty;

    [Required]
    [MaxLength(64)]
    public string TenantId { get; set; } = string.Empty;

    [Required]
    [MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    public List<string> Scopes { get; set; } = [];

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public DateTime? ExpiresAtUtc { get; set; }

    public DateTime? RevokedAtUtc { get; set; }

    public DateTime? LastUsedAtUtc { get; set; }

    public bool IsActive =>
        RevokedAtUtc is null &&
        (ExpiresAtUtc is null || ExpiresAtUtc.Value > DateTime.UtcNow);
}

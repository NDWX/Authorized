namespace Pug.Authorized.Rest;

/// <summary>
/// One subject's access control entries at a scope, as the Web API returns an access control list: an array of these.
/// </summary>
public class SubjectAccessControlEntries
{
	public Noun Subject { get; init; } = null!;

	public IEnumerable<AccessControlEntry> Entries { get; init; } = Array.Empty<AccessControlEntry>();
}

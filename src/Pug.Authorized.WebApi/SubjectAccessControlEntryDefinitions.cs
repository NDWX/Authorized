namespace Pug.Authorized.Rest;

/// <summary>
/// The access control entries to set for one subject at a scope, as the Web API accepts an access control list: an
/// array of these, each subject at most once.
/// </summary>
public class SubjectAccessControlEntryDefinitions
{
	public Noun? Subject { get; init; }

	/// <summary>
	/// The subject's new entries, replacing all of its entries at the scope; empty removes them. Required, so that a
	/// missing property cannot remove a subject's entries by accident.
	/// </summary>
	public IEnumerable<AccessControlEntryDefinition>? Entries { get; init; }
}

namespace Pug.Authorized;

public class Options
{
	public string AdministratorRole { get; set; }
		
	public string AdministrativeUser { get; set; }
		
	/// <summary>
	/// Formerly the domain of the host's own administrative objects. No permission check uses it any more, and
	/// <see cref="Authorized"/> no longer requires it to be set.
	/// </summary>
	[Obsolete( "No permission check uses ManagementDomain; it will be removed in a later version." )]
	public string ManagementDomain { get; set; }

	public AdministrativeActionGrantees AdministrativeActionGrantees { get; set; } =
		AdministrativeActionGrantees.Administrators;
}
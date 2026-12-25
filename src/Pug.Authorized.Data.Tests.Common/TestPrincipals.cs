using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Security;

namespace Pug.Authorized.Data.Tests.Common;

/// <summary>
/// The principals the contract tests act as, and their roles.
/// </summary>
public static class TestPrincipals
{
	/// <summary>A member of <see cref="AdministratorRole"/>, who may manage access control entries.</summary>
	public const string Administrator = "administrator";

	/// <summary>An ordinary user, whose permissions the tests check.</summary>
	public const string User = "user";

	public const string AdministratorRole = "ADMINISTRATORS";

	internal static readonly IReadOnlyDictionary<string, string[]> Roles = new Dictionary<string, string[]>
	{
		[Administrator] = new[] { "USERS", AdministratorRole },
		[User] = new[] { "USERS", "GROUP1" }
	};
}

/// <summary>
/// Returns the identity of whichever principal a test has made current.
/// </summary>
internal class TestPrincipalIdentityAccessor : IPrincipalIdentityAccessor
{
	public string Principal { get; set; } = TestPrincipals.User;

	public IPrincipalIdentity GetPrincipalIdentity() =>
		new BasicPrincipalIdentity( Principal, Principal, true, string.Empty, new Dictionary<string, string>() );
}

/// <summary>
/// Returns the roles in <see cref="TestPrincipals.Roles"/>; an unknown principal has none.
/// </summary>
internal class TestPrincipalRoleProvider : IPrincipalRoleProvider
{
	public IEnumerable<string> GetPrincipalRoles( string principal ) =>
		TestPrincipals.Roles.TryGetValue( principal, out string[] roles ) ? roles : new string[0];

	public Task<IEnumerable<string>> GetPrincipalRolesAsync( string principal ) =>
		Task.FromResult( GetPrincipalRoles( principal ) );

	public bool PrincipalIsInRole( string principal, string role ) => GetPrincipalRoles( principal ).Contains( role );

	public Task<bool> PrincipalIsInRoleAsync( string principal, string role ) =>
		Task.FromResult( PrincipalIsInRole( principal, role ) );

	public bool PrincipalIsInRoles( string principal, ICollection<string> roles ) =>
		roles.All( role => PrincipalIsInRole( principal, role ) );

	public Task<bool> PrincipalIsInRolesAsync( string principal, ICollection<string> roles ) =>
		Task.FromResult( PrincipalIsInRoles( principal, roles ) );
}

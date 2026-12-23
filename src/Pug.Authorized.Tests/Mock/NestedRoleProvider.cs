using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Security;

namespace Pug.Authorized.Tests.Mock;

/// <summary>
/// A role provider whose roles are nested: the user <see cref="User"/> is a member of <see cref="Team"/>, which is a
/// member of <see cref="Department"/>, which is a member of <see cref="Company"/>. The administrator
/// <see cref="DummyUserRoleProvider._administrator"/> is a member of ADMINISTRATORS.
/// </summary>
/// <remarks>
/// With <see cref="Transitive"/> set, as by default, a principal's roles are every role it belongs to directly or
/// through another role, as the Azure AD role provider returns them. Cleared, they are only the roles it belongs to
/// directly.
/// </remarks>
internal class NestedRoleProvider : IPrincipalRoleProvider
{
	public const string User = "nested.user", Team = "TEAM", Department = "DEPARTMENT", Company = "COMPANY";

	private readonly Dictionary<string, string[]> _directRoles = new ()
	{
		[User] = new[] { Team },
		[Team] = new[] { Department },
		[Department] = new[] { Company },
		[DummyUserRoleProvider._administrator] = new[] { "ADMINISTRATORS" }
	};

	public bool Transitive { get; set; } = true;

	private IEnumerable<string> RolesOf( string principal )
	{
		if( !Transitive )
			return _directRoles.TryGetValue( principal, out string[] direct ) ? direct : Enumerable.Empty<string>();

		// Walks up the membership graph. The visited set ends the walk, even if the memberships form a cycle.
		HashSet<string> roles = new ();
		Stack<string> pending = new ( new[] { principal } );

		while( pending.Count > 0 )
		{
			if( !_directRoles.TryGetValue( pending.Pop(), out string[] parents ) )
				continue;

			foreach( string parent in parents )
				if( roles.Add( parent ) )
					pending.Push( parent );
		}

		return roles;
	}

	public bool PrincipalIsInRole( string principal, string role ) => RolesOf( principal ).Contains( role );

	public Task<bool> PrincipalIsInRoleAsync( string principal, string role ) =>
		Task.FromResult( PrincipalIsInRole( principal, role ) );

	public bool PrincipalIsInRoles( string principal, ICollection<string> roles ) =>
		roles.All( RolesOf( principal ).Contains );

	public Task<bool> PrincipalIsInRolesAsync( string principal, ICollection<string> roles ) =>
		Task.FromResult( PrincipalIsInRoles( principal, roles ) );

	public IEnumerable<string> GetPrincipalRoles( string principal ) => RolesOf( principal ).ToArray();

	public Task<IEnumerable<string>> GetPrincipalRolesAsync( string principal ) =>
		Task.FromResult( GetPrincipalRoles( principal ) );
}

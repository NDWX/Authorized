using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Pug.Application.Security;

namespace Pug.Authorized.Tests.Mock;

/// <summary>
/// The roles of <see cref="DummyUserRoleProvider"/>, counting how often the roles of a principal are asked for.
/// </summary>
internal class CountingRoleProvider : IPrincipalRoleProvider
{
	private readonly DummyUserRoleProvider _roles = new ();
	private int _rolesRequests;

	public int RolesRequests => _rolesRequests;

	public void ResetCount() => Interlocked.Exchange( ref _rolesRequests, 0 );

	public bool PrincipalIsInRole( string principal, string role ) => _roles.UserIsInRole( principal, role );

	public Task<bool> PrincipalIsInRoleAsync( string principal, string role ) =>
		Task.FromResult( _roles.UserIsInRole( principal, role ) );

	public bool PrincipalIsInRoles( string principal, ICollection<string> roles ) =>
		_roles.UserIsInRoles( principal, roles );

	public Task<bool> PrincipalIsInRolesAsync( string principal, ICollection<string> roles ) =>
		Task.FromResult( _roles.UserIsInRoles( principal, roles ) );

	public IEnumerable<string> GetPrincipalRoles( string principal )
	{
		Interlocked.Increment( ref _rolesRequests );

		return _roles.GetUserRoles( principal );
	}

	public Task<IEnumerable<string>> GetPrincipalRolesAsync( string principal )
	{
		Interlocked.Increment( ref _rolesRequests );

		return _roles.GetUserRolesAsync( principal );
	}
}

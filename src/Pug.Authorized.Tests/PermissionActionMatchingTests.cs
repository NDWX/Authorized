using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// Permission checks must match the action exactly. Before the data-store lookup was split, a check went
/// through the same SQL 'like' filter as listing, so '%', '_' and letter case widened which entries
/// answered it, and a blank action matched every action.
/// </summary>
/// <remarks>
/// The class has its own <see cref="StandardTestContext"/>, and therefore its own database file. The only
/// grants in it are the ones <see cref="InitializeAsync"/> sets, so a check that should be denied cannot be
/// denied by accident through some other entry.
/// </remarks>
public class PermissionActionMatchingTests : IClassFixture<StandardTestContext>, IAsyncLifetime
{
	private static readonly Noun UserSubject = new () { Type = SubjectTypes.User, Identifier = DummyUserRoleProvider._user };

	private static readonly NounQualifier Document1 = new ()
	{
		Domain = "DEFAULT",
		Type = "DOCUMENT",
		Identifier = "DOCUMENT1"
	};

	private static readonly NounQualifier AllDomains = new ()
	{
		Domain = string.Empty,
		Type = string.Empty,
		Identifier = string.Empty
	};

	private static readonly Dictionary<string, IEnumerable<string>> NoContext = new ();

	private StandardTestContext TestContext { get; }

	public PermissionActionMatchingTests( StandardTestContext testContext )
	{
		TestContext = testContext;
	}

	/// <summary>
	/// Runs before each test. As the administrator, it grants the user READ on <see cref="Document1"/> and
	/// EXPORT in all domains. Setting the entries replaces any earlier ones, so repeating this is harmless.
	/// </summary>
	public async Task InitializeAsync()
	{
		TestContext.SetCurrentUser( DummyUserRoleProvider._administrator );

		await TestContext.Authorized.SetAccessControlEntriesAsync(
				StandardTestContext.Purpose, Document1, UserSubject, new[] { Allowed( "READ" ) } );

		await TestContext.Authorized.SetAccessControlEntriesAsync(
				StandardTestContext.Purpose, AllDomains, UserSubject, new[] { Allowed( "EXPORT" ) } );
	}

	public Task DisposeAsync() => Task.CompletedTask;

	private static AccessControlEntryDefinition Allowed( string action ) =>
		new ()
		{
			Action = action,
			Permissions = Permissions.Allowed,
			Context = Array.Empty<AccessControlContextEntry>()
		};

	private Task<Permissions> IsAuthorizedAsync( string action ) =>
		TestContext.Authorized.IsAuthorizedAsync( UserSubject, action, Document1, NoContext, StandardTestContext.Purpose );

	[Fact]
	public async Task GrantedActionShouldBeAllowed()
	{
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ" ) );
	}

	[Theory]
	[InlineData( "%" )]     // matched every action through 'like'
	[InlineData( "REA_" )]  // matched READ through 'like'
	[InlineData( "R%" )]
	[InlineData( "read" )]  // matched READ through SQLite's case-insensitive 'like'
	public async Task ActionThatOnlyMatchesAGrantAsAPatternShouldBeDenied( string action )
	{
		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( action ) );
	}

	[Fact]
	public async Task GrantForAllDomainsShouldApplyToAnObjectInADomain()
	{
		// reaches the last fallback step in GetEffectivePermissionAsync, which looks up the all-domains scope
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "EXPORT" ) );
	}

#pragma warning disable CS0618 // the overload under test takes the obsolete DomainObject
	[Theory]
	[InlineData( null )]
	[InlineData( "" )]
	[InlineData( "   " )]
	public async Task BlankActionShouldBeRejectedByOverloadWithEffectiveRoles( string action )
	{
		// this overload is public on Authorized but not part of IAuthorized
		Authorized authorized = (Authorized)TestContext.Authorized;

		DomainObject document1 = new ()
		{
			Domain = Document1.Domain,
			Object = new Pug.Application.Security.Noun { Type = Document1.Type, Identifier = Document1.Identifier }
		};

		await Assert.ThrowsAsync<ArgumentException>(
				() => authorized.IsAuthorizedAsync(
						UserSubject, Array.Empty<string>(), action, document1, NoContext, StandardTestContext.Purpose )
			);
	}
#pragma warning restore CS0618
}

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// Checks that <see cref="Authorized"/> rejects options and arguments it cannot use, before it reads or
/// writes anything.
/// </summary>
public class ValidationTests : IClassFixture<StandardTestContext>
{
	private const string Purpose = "TEST";

	private static readonly Noun UserSubject = new () { Type = SubjectTypes.User, Identifier = DummyUserRoleProvider._user };

	private static readonly Dictionary<string, IEnumerable<string>> NoContext = new ();

	private static readonly AccessControlEntryDefinition[] ReadAllowed =
	{
		new () { Action = "READ", Permissions = Permissions.Allowed, Context = Array.Empty<AccessControlContextEntry>() }
	};

	private StandardTestContext TestContext { get; }

	public ValidationTests( StandardTestContext testContext )
	{
		TestContext = testContext;
		TestContext.SetCurrentUser( DummyUserRoleProvider._administrator );
	}

	private IAuthorized Authorized => TestContext.Authorized;

	// Options.ManagementDomain is obsolete: Authorized no longer requires it, so options without one are accepted.
	[Fact]
	public void OptionsWithoutManagementDomainShouldBeAccepted()
	{
		Authorized authorized = new (
			new Options { AdministratorRole = "ADMINISTRATORS" },
			new DefaultIdentifierGenerator(),
			new DummySessionUserIdentityAccessor(),
			new DummyUserRoleProvider(),
			TestContext.DataStore );

		Assert.NotNull( authorized );
	}

	public static IEnumerable<object[]> InvalidScopes() => new[]
	{
		// an identifier without a domain: an object belongs to exactly one domain
		new object[] { new NounQualifier { Domain = string.Empty, Type = "DOCUMENT", Identifier = "DOCUMENT1" } },
		new object[] { new NounQualifier { Domain = null, Type = "DOCUMENT", Identifier = "DOCUMENT1" } },
		// an identifier without a type
		new object[] { new NounQualifier { Domain = "DEFAULT", Type = string.Empty, Identifier = "DOCUMENT1" } },
		new object[] { new NounQualifier { Domain = string.Empty, Type = string.Empty, Identifier = "DOCUMENT1" } }
	};

	[Theory]
	[MemberData( nameof(InvalidScopes) )]
	public async Task ScopeWithAnIdentifierButNoDomainOrTypeShouldBeRejectedByEveryMember( NounQualifier scope )
	{
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.IsAuthorizedAsync( UserSubject, "READ", scope, NoContext, Purpose ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.GetAccessControlEntriesAsync( Purpose, scope, UserSubject ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.GetAccessControlListsAsync( Purpose, scope ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.SetAccessControlEntriesAsync( Purpose, scope, UserSubject, ReadAllowed ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.SetAccessControlListsAsync(
				Purpose, scope,
				new Dictionary<Noun, IEnumerable<AccessControlEntryDefinition>> { [UserSubject] = ReadAllowed } ) );
	}

	public static IEnumerable<object[]> ValidScopes() => new[]
	{
		new object[] { new NounQualifier { Domain = "DEFAULT", Type = "DOCUMENT", Identifier = "DOCUMENT1" } },
		new object[] { new NounQualifier { Domain = "DEFAULT", Type = "DOCUMENT", Identifier = string.Empty } },
		new object[] { new NounQualifier { Domain = "DEFAULT", Type = string.Empty, Identifier = string.Empty } },
		new object[] { new NounQualifier { Domain = string.Empty, Type = "DOCUMENT", Identifier = string.Empty } },
		new object[] { new NounQualifier { Domain = string.Empty, Type = string.Empty, Identifier = string.Empty } },
		new object[] { new NounQualifier() }
	};

	[Theory]
	[MemberData( nameof(ValidScopes) )]
	public async Task ScopeWhoseFieldsNarrowFromTheDomainShouldBeAccepted( NounQualifier scope )
	{
		// nothing is granted, so the check denies; what matters is that it does not throw
		Assert.Equal( Permissions.Denied, await Authorized.IsAuthorizedAsync( UserSubject, "READ", scope, NoContext, Purpose ) );

		await Authorized.GetAccessControlEntriesAsync( Purpose, scope, UserSubject );
	}

	// A blank purpose is a purpose like any other: entries stored under it answer checks under it, and only
	// those. A null purpose means the same as an empty one. Each case uses its own domain and type, so that no
	// entry another case or test stores, at the document or at a broader scope, answers this case's checks.
	[Theory]
	[InlineData( null, "" )]
	[InlineData( "", null )]
	[InlineData( "", "" )]
	[InlineData( " ", " " )]
	public async Task BlankPurposeShouldBeAccepted( string storedPurpose, string checkedPurpose )
	{
		NounQualifier document = new ()
		{
			Domain = $"D{Guid.NewGuid():N}", Type = $"T{Guid.NewGuid():N}", Identifier = "DOCUMENT1"
		};

		await Authorized.SetAccessControlEntriesAsync( storedPurpose, document, UserSubject, ReadAllowed );

		Assert.Equal( Permissions.Allowed,
					await Authorized.IsAuthorizedAsync( UserSubject, "READ", document, NoContext, checkedPurpose ) );
		Assert.Equal( "READ",
					Assert.Single( await Authorized.GetAccessControlEntriesAsync( checkedPurpose, document, UserSubject ) )
						.Definition.Action );
		Assert.Single( await Authorized.GetAccessControlListsAsync( checkedPurpose, document ) );

		// The entries belong to the blank purpose only.
		Assert.Equal( Permissions.Denied,
					await Authorized.IsAuthorizedAsync( UserSubject, "READ", document, NoContext, Purpose ) );
		Assert.Equal( Permissions.Denied,
					await Authorized.IsAuthorizedAsync(
						UserSubject, "READ", document, NoContext, string.IsNullOrEmpty( checkedPurpose ) ? " " : "" ) );

		await Authorized.SetAccessControlListsAsync(
			checkedPurpose, document,
			new Dictionary<Noun, IEnumerable<AccessControlEntryDefinition>>
			{
				[UserSubject] = Array.Empty<AccessControlEntryDefinition>()
			} );

		Assert.Equal( Permissions.Denied,
					await Authorized.IsAuthorizedAsync( UserSubject, "READ", document, NoContext, storedPurpose ) );
	}

	[Fact]
	public async Task MissingOrIncompleteSubjectShouldBeRejected()
	{
		NounQualifier document = new () { Domain = "DEFAULT", Type = "DOCUMENT", Identifier = "DOCUMENT1" };

		await Assert.ThrowsAsync<ArgumentNullException>(
			() => Authorized.IsAuthorizedAsync( null!, "READ", document, NoContext, Purpose ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.IsAuthorizedAsync( new Noun { Type = SubjectTypes.User }, "READ", document, NoContext, Purpose ) );
		await Assert.ThrowsAsync<ArgumentException>(
			() => Authorized.SetAccessControlEntriesAsync(
				Purpose, document, new Noun { Identifier = "USER1" }, ReadAllowed ) );
	}

	[Fact]
	public async Task MissingObjectShouldBeRejected()
	{
		await Assert.ThrowsAsync<ArgumentNullException>(
			() => Authorized.IsAuthorizedAsync( UserSubject, "READ", (NounQualifier)null!, NoContext, Purpose ) );
	}
}

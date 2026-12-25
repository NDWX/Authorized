using System.Collections.Generic;
using System.Threading.Tasks;
using Pug.Application.Data;
using Pug.Application.Security;

namespace Pug.Authorized.Data
{
	/// <summary>
	/// Storage for access control entries: what each subject (a user or a group) is allowed or denied to do,
	/// for a purpose, at a scope.
	/// </summary>
	/// <remarks>
	/// <para>
	/// <b>Scopes.</b> Every entry is stored against a <see cref="NounQualifier"/>, called the entry's scope.
	/// An empty field means the entry applies to everything at that level:
	/// </para>
	/// <list type="table">
	///		<listheader>
	///			<term>Domain, Type, Identifier</term>
	///			<description>The entry applies to</description>
	///		</listheader>
	///		<item>
	///			<term>all set</term>
	///			<description>one object</description>
	///		</item>
	///		<item>
	///			<term>Identifier empty</term>
	///			<description>every object of the type, in the domain</description>
	///		</item>
	///		<item>
	///			<term>Type and Identifier empty</term>
	///			<description>every object in the domain</description>
	///		</item>
	///		<item>
	///			<term>Domain and Identifier empty</term>
	///			<description>every object of the type, in every domain</description>
	///		</item>
	///		<item>
	///			<term>all empty</term>
	///			<description>every object in every domain</description>
	///		</item>
	/// </list>
	/// <para>
	/// An identifier always comes with a type and a domain: an object belongs to exactly one domain, so the
	/// business logic rejects a scope with an identifier but no domain or no type, and never passes one here.
	/// </para>
	/// <para>
	/// A null field means the same as an empty one: "any". No domain, type or object is identified by the
	/// empty string. Every member treats a null <see cref="NounQualifier.Domain"/>,
	/// <see cref="NounQualifier.Type"/> or <see cref="NounQualifier.Identifier"/> as an empty string, both when
	/// it stores an entry and when it looks entries up.
	/// </para>
	/// <para>
	/// <b>Exact matching.</b> Every member compares the purpose, each field of the scope, the subject's type
	/// and identifier, and the action exactly and case-sensitively. No member treats any character as a
	/// wildcard, and no member widens a scope: a lookup for one object does not return entries stored for its
	/// type, its domain or all domains. Widening a permission check to broader scopes is the caller's job
	/// (see <c>Authorized.GetEffectivePermissionAsync</c>), so that it can decide which scope takes precedence.
	/// </para>
	/// <para>
	/// <b>Results.</b> A member that returns a collection never returns null; it returns an empty collection
	/// when nothing matches. The order of entries is not specified.
	/// </para>
	/// <para>
	/// <b>Transactions.</b> The business logic calls these members through
	/// <c>IApplicationData&lt;T&gt;.PerformAsync</c> or <c>ExecuteAsync</c>, which run each call inside an
	/// ambient <see cref="System.Transactions.TransactionScope"/>. Each call is a transaction of its own
	/// (<see cref="System.Transactions.TransactionScopeOption.RequiresNew"/>): a read runs at
	/// <see cref="System.Transactions.IsolationLevel.RepeatableRead"/> and a write at
	/// <see cref="System.Transactions.IsolationLevel.ReadCommitted"/>. An implementation must take part in that
	/// transaction at a level that gives at least those guarantees, either by letting its connection enlist when
	/// it opens or by enlisting itself, as the SQLite provider does. Replacing a subject's entries reads them,
	/// deletes them and then inserts them again, and relies on all three steps being committed or rolled back
	/// together.
	/// </para>
	/// <para>
	/// <b>Concurrent replacements.</b> Read Committed alone does not keep two replacements at the same scope
	/// apart: neither sees the rows the other inserts, so the later one can fail on the unique constraint, or,
	/// when the two replace different actions, leave the subject with both sets of entries. The business logic
	/// therefore calls <see cref="LockObjectAsync"/> first in every write, so that writes to the same scope run
	/// one after the other.
	/// </para>
	/// </remarks>
	public interface IAuthorizedDataStore : IApplicationDataSession
	{
		/// <summary>
		/// Lists every access control entry that is stored for exactly <paramref name="domainObject"/> and
		/// <paramref name="subject"/>, for all actions, including registration and last-update details.
		/// </summary>
		/// <remarks>
		/// Used to show a subject's entries, and to find the existing entries when a subject's entries are
		/// replaced, so that an entry that is kept retains its identifier and registration details. It is not
		/// used for permission checks; those use <see cref="GetAccessControlEntryDefinitionsForActionAsync"/>.
		/// </remarks>
		/// <param name="purpose">The purpose the entries are stored for.</param>
		/// <param name="domainObject">The exact scope to list. Must not be null.</param>
		/// <param name="subject">The subject whose entries to list. Must not be null.</param>
		/// <returns>The matching entries, or an empty sequence.</returns>
		/// <exception cref="System.ArgumentNullException"><paramref name="domainObject"/> is null.</exception>
		Task<IEnumerable<AccessControlEntry>> GetAccessControlEntriesAsync(
			string purpose, NounQualifier domainObject, Noun subject
		);

		/// <summary>
		/// Gets the definitions of the access control entries that grant or deny exactly
		/// <paramref name="action"/> to <paramref name="subject"/> at exactly <paramref name="scope"/>.
		/// </summary>
		/// <remarks>
		/// <para>
		/// Used for permission checks. A single check calls it once for each scope it widens through, for the
		/// subject and for each of the subject's roles, so it returns only the definitions, not the
		/// registration and last-update details.
		/// </para>
		/// <para>
		/// It returns every matching definition, whether it allows or denies, and whatever its context
		/// conditions are; the caller evaluates the context and decides the outcome.
		/// </para>
		/// <para>
		/// Unlike <see cref="GetAccessControlEntriesAsync"/>, this member must never return the entries of
		/// more than one action. It must reject a null or blank <paramref name="action"/> instead of treating it
		/// as "every action", because that would let a check for no particular action be answered by any grant.
		/// </para>
		/// </remarks>
		/// <param name="purpose">The purpose the entries are stored for.</param>
		/// <param name="scope">
		/// The exact scope to look up; see the interface remarks for how broader scopes are expressed. Must not
		/// be null.
		/// </param>
		/// <param name="subject">The subject whose entries to look up. Must not be null.</param>
		/// <param name="action">The action being checked, compared exactly and case-sensitively.</param>
		/// <returns>The matching definitions, or an empty sequence.</returns>
		/// <exception cref="System.ArgumentNullException"><paramref name="scope"/> is null.</exception>
		/// <exception cref="System.ArgumentException"><paramref name="action"/> is null, empty or whitespace.</exception>
		Task<IEnumerable<AccessControlEntryDefinition>> GetAccessControlEntryDefinitionsForActionAsync(
			string purpose, NounQualifier scope, Noun subject, string action
		);

		/// <summary>
		/// Lists every access control entry that is stored for exactly <paramref name="domainObject"/>, for all
		/// subjects and all actions, grouped by subject, including registration and last-update details.
		/// </summary>
		/// <remarks>
		/// Used to show who has which entries on a scope. A subject appears as a key only if it has at least one
		/// entry, so every value is a non-empty sequence.
		/// </remarks>
		/// <param name="purpose">The purpose the entries are stored for.</param>
		/// <param name="domainObject">The exact scope to list. Must not be null.</param>
		/// <returns>The entries of each subject, or an empty dictionary.</returns>
		/// <exception cref="System.ArgumentNullException"><paramref name="domainObject"/> is null.</exception>
		Task<IDictionary<Noun, IEnumerable<AccessControlEntry>>> GetAccessControlListsAsync(
			string purpose, NounQualifier domainObject
		);

		/// <summary>
		/// Deletes the access control entries stored for exactly <paramref name="domainObject"/>, for all
		/// actions: those of <paramref name="subject"/> only, or those of every subject when
		/// <paramref name="subject"/> is null.
		/// </summary>
		/// <remarks>
		/// Used, together with <see cref="InsertAsync"/>, to replace a subject's entries. Entries stored for a
		/// broader or narrower scope are not deleted. Deleting entries that do not exist is not an error.
		/// </remarks>
		/// <param name="purpose">The purpose the entries are stored for.</param>
		/// <param name="domainObject">The exact scope whose entries to delete. Must not be null.</param>
		/// <param name="subject">The subject whose entries to delete, or null for every subject.</param>
		/// <exception cref="System.ArgumentNullException"><paramref name="domainObject"/> is null.</exception>
		Task DeleteAccessControlEntriesAsync( string purpose, NounQualifier domainObject, Noun? subject = null );

		/// <summary>
		/// Waits until no other transaction holds the lock on exactly <paramref name="domainObject"/>, then takes
		/// that lock and holds it until the current transaction commits or rolls back.
		/// </summary>
		/// <remarks>
		/// <para>
		/// The business logic calls this first in every write, before it reads the entries it is about to
		/// replace, so that a write to a scope sees what an earlier write to that scope committed. Permission
		/// checks never take the lock, so they never wait for a write; a check that runs while a write is in
		/// progress uses the entries committed before that write.
		/// </para>
		/// <para>
		/// The lock covers the scope for every purpose and every subject, and only that exact scope: a lock on
		/// a type (an empty identifier) or a domain (an empty type and identifier) does not lock the objects
		/// under it. A null domain, type or identifier is treated as an empty string, as in every other member.
		/// </para>
		/// <para>
		/// The lock must be released by the end of the transaction, not by the end of the session. A store
		/// whose transactions already exclude each other, such as SQLite's, whose writes begin by taking the
		/// database's single write lock, may do nothing. How long the call may wait is up to the
		/// implementation, for example the command timeout; when it gives up, it throws.
		/// </para>
		/// </remarks>
		/// <param name="domainObject">The exact scope to lock. Must not be null.</param>
		/// <exception cref="System.ArgumentNullException"><paramref name="domainObject"/> is null.</exception>
		Task LockObjectAsync( NounQualifier domainObject );

		/// <summary>
		/// Determines whether any access control entry with <paramref name="identifier"/> is stored, for any
		/// purpose, scope or subject.
		/// </summary>
		/// <remarks>
		/// Used to make sure a newly generated identifier is not already in use before an entry is inserted
		/// with it.
		/// </remarks>
		/// <param name="identifier">The entry identifier to look for.</param>
		/// <returns><see langword="true"/> if an entry with the identifier is stored.</returns>
		Task<bool> AccessControlEntryExistsAsync( string identifier );

		/// <summary>
		/// Stores <paramref name="accessControlEntry"/> for <paramref name="subject"/> at exactly
		/// <paramref name="domainObject"/>, exactly as given.
		/// </summary>
		/// <remarks>
		/// <para>
		/// The implementation does not generate the identifier or any timestamp. It stores
		/// <see cref="AccessControlEntry.Registration"/> and <see cref="AccessControlEntry.LastUpdate"/> as
		/// given; <see cref="AccessControlEntry.LastUpdate"/> may be null.
		/// </para>
		/// <para>
		/// It must fail, by throwing, rather than overwrite an existing entry, when either of these is already
		/// stored: an entry with the same identifier; or an entry with the same purpose, scope, subject and
		/// action. Each subject therefore has at most one entry per action at a scope.
		/// </para>
		/// <para>
		/// The business logic updates an entry by deleting it with
		/// <see cref="DeleteAccessControlEntriesAsync"/> and inserting it again with the same identifier, so an
		/// identifier must be reusable once its entry is deleted.
		/// </para>
		/// </remarks>
		/// <param name="purpose">The purpose to store the entry for.</param>
		/// <param name="domainObject">The scope to store the entry against. Must not be null.</param>
		/// <param name="subject">The subject the entry applies to. Must not be null.</param>
		/// <param name="accessControlEntry">The entry to store. Must not be null.</param>
		/// <exception cref="System.ArgumentNullException"><paramref name="domainObject"/> is null.</exception>
		Task InsertAsync(
			string purpose, NounQualifier domainObject, Noun subject,
			AccessControlEntry accessControlEntry
		);
	}
}

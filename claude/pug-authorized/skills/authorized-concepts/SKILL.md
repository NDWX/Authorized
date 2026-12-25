---
name: authorized-concepts
description: Use when designing with, explaining or debugging Pug.Authorized (the multi-tenant access control list framework for .NET), i.e. understanding purposes, scopes (NounQualifier domain, type and identifier, and which combinations are valid), subjects (users and groups), access control entries and their context conditions, how IsAuthorizedAsync resolves a permission through the object, its type, its domain, the type in every domain and every domain, how a subject's roles add up and why a denial wins, who may view or manage entries (AdministrativeActions, AdministrativeActionGrantees, the administrator user and role, the management domain), or deciding whether Pug.Authorized can express a rule at all. Start here, then load the sibling skill for the task.
---

# Pug.Authorized concepts

Pug.Authorized is a library. It stores **access control entries**: an action, allowed or denied, for a subject, at a scope, under a purpose. It answers "may this subject do this action on this object?" by looking the entries up through broader and broader scopes. It never decides who a user is or which roles they have; the host supplies both.

Everything below is enforced by the library. The sibling skills say how to wire it (`authorized-host`), call it (`authorized-api`) and upgrade a host (`authorized-upgrade`).

## The model

| Term | Type | Meaning |
|---|---|---|
| **Purpose** | `string` | A namespace for entries: one data store can serve several unrelated authorization concerns. Every call names one, and entries of one purpose never answer a check for another. Any string is a purpose, a blank one (`""` or whitespace) included; `null` means the same as `""`. |
| **Scope** (object) | `NounQualifier` (`Pug.Application.Security`): `Domain`, `Type`, `Identifier` | What an entry applies to, or what a check asks about. See the scopes table. |
| **Subject** | `Noun` (`Pug.Authorized`): `Type`, `Identifier` | Who the entry is for: `SubjectTypes.User` (`"USER"`) or `SubjectTypes.Group` (`"GROUP"`, a role). Both fields required. |
| **Entry** | `AccessControlEntryDefinition`: `Action`, `Permissions`, `Context` | One action for one subject at one scope. Stored as an `AccessControlEntry` with an `Identifier`, a `Registration` and a `LastUpdate` stamp. |
| **Permission** | `Permissions` (flags): `None` = 0, `Denied` = 1, `Allowed` = 2 | `None` means "no entry decides". |
| **Context** | `AccessControlContextEntry[]`: `Key`, `MatchType`, `Values` | Conditions an entry needs before it applies; see context conditions. An empty array means the entry always applies. |

A subject has **at most one entry per action at one scope** under one purpose: the data store enforces it with a unique constraint, so two definitions for the same action in one write fail.

Actions are compared exactly and case-sensitively. There are no wildcards: an entry for `READ` never answers a check for `READ_ALL`, and `%` or `_` in an action is an ordinary character.

## Scopes

A scope's fields narrow it from left to right. An empty or null field means "every" at that level.

| Domain | Type | Identifier | The entry applies to |
|---|---|---|---|
| set | set | set | one object |
| set | set | empty | every object of the type, in the domain |
| set | empty | empty | every object in the domain |
| empty | set | empty | every object of the type, in **every** domain, including domains created later |
| empty | empty | empty | every object in every domain |

**An identifier always needs a type and a domain.** An object belongs to exactly one domain: two objects with the same identifier in two domains are two different objects. So there is no scope for "this object in every domain", and every `IAuthorized` member throws `ArgumentException` for a scope with an identifier but no domain, or an identifier but no type. A null field means the same as an empty one; whitespace counts as empty.

Domain is the tenant boundary: no entry in one domain answers a check in another. Only the two "every domain" scopes cross it.

## How a check is resolved

`IsAuthorizedAsync(subject, action, object, context, purpose)` first resolves the subject's own permission, then each of its roles'. For one subject, it looks through these scopes in order, and **the first scope that has a permission decides**, whether it allows or denies:

1. the object itself: (domain, type, identifier);
2. every object of the type in the domain: (domain, type, empty), if the object has an identifier;
3. every object in the domain: (domain, empty, empty), if the object has a type;
4. every object of the type in every domain: (empty, type, empty), if the object has a domain and a type;
5. every object in every domain: (empty, empty, empty), if the object has a domain.

Consequences:

- A narrower entry always overrides a broader one. A denial on one object beats a grant on its type, and an entry in the object's own domain (steps 1 to 3) beats any entry for every domain (steps 4 and 5).
- To let a subject act on one type of object in every tenant, grant it at (empty, type, empty). To keep it out of one tenant anyway, deny it at that domain (step 3), or at the type in that domain (step 2).
- To let a subject act on a specific object, grant it at that object in its domain. A shared service that must act on "the same" object in every tenant needs one entry per domain, or a grant on the type in every domain.

**Within one scope**, the entries for the action whose context conditions all match decide: any matching denial gives `Denied`, otherwise the strongest matching grant. Entries whose conditions do not match are ignored, as if absent, and the search moves on to the next scope.

**Roles.** The role provider (`IPrincipalRoleProvider.GetPrincipalRolesAsync(subject.Identifier)`) supplies the subject's roles. Each role is resolved as a `GROUP` subject through the same five steps. Pug.Authorized asks the role provider once per check and does not look up the roles of the roles it returns, so **the role provider must return every role the subject belongs to, directly or through another role**. A role provider that returns only direct membership makes an outer role's grant or denial count for nobody but that role's direct members, without any error. The Azure AD role provider (`Pug.Application.Security.AzureADRoleProvider`) returns them all, through Microsoft Graph's transitive membership. When the subject is a group, the role provider is asked for that group's roles, so they count as well. In `IAuthorized.IsAuthorizedAsync`, a denial for the subject or for any role makes the answer `Denied`; otherwise the answer is `Allowed` if the subject or any role is allowed.

The overload that takes `effectiveRoles`, which only the `Authorized` class has (with a `NounQualifier` or the obsolete `DomainObject`), differs only in which roles count: it uses the roles passed in as given and does not ask the role provider, for a user or a group, in any domain. The caller must therefore pass every role that should count, nested ones included. The denial rule is the same: a denial for the subject or for any role gives `Denied`, even over the subject's own grant.

**The answer** of `IsAuthorizedAsync` is only ever `Allowed` or `Denied`: no entry anywhere (`None`) is reported as `Denied`.

## Context conditions

An entry's `Context` lists conditions; the check passes a `context` dictionary of key to values. An entry applies only if **every** one of its conditions has its key in the dictionary and matches:

| `MatchType` | Matches when the values passed for the key |
|---|---|
| `Equals` | are exactly one value, equal to the condition's first value |
| `In` | are all among the condition's values |
| `NotIn` | include none of the condition's values |
| `NotEqual` | do not include the condition's first value |
| `Like` | each contain the condition's first value as a substring (not SQL `LIKE`) |

A key missing from the dictionary means the condition does not match, so the entry does not apply, not even a denial.

## Who may view and manage entries

Reading and writing entries is itself authorized, as the **current principal** (`IPrincipalIdentityAccessor`), through the same resolution, under the same purpose and on the same scope as the entries:

- **Writing** (`SetAccessControlEntriesAsync`, `SetAccessControlListsAsync`): allowed if the current principal is allowed `AdministrativeActions.ManagePermissions` (`"MANAGE_ACCESS_CONTROL_ENTRIES"`) on the scope, or is an administrator and is not denied it. This does not depend on `AdministrativeActionGrantees`.
- **Reading** depends on `Options.AdministrativeActionGrantees`:

| Value | `GetAccessControlEntriesAsync` | `GetAccessControlListsAsync` |
|---|---|---|
| `Administrators` (default) | administrators only | administrators only |
| `AllowedUsers` | allowed `AdministrativeActions.ViewPermissions` (`"VIEW_ACCESS_CONTROL_ENTRIES"`), or an administrator not denied it | the same |
| `Subject` | only a `USER` reading their own entries | nobody |

An **administrator** is the user whose identifier equals `Options.AdministrativeUser`, or any user in the role `Options.AdministratorRole`. A refused read or write throws `NotAuthorized` (`Pug.Application.Security`).

The administrative checks pass these context keys (`AdministrativeAccessControlContextKeys`), so administrative grants can be conditional: `OBJECT.DOMAIN`, `OBJECT.TYPE`, `OBJECT.IDENTIFIER`, `PURPOSE`, and, when reading one subject's entries, `SUBJECT.TYPE` and `SUBJECT.IDENTIFIER`.

**The management domain** (`Options.ManagementDomain`) is obsolete. No permission check uses it, and the `Authorized` constructor no longer requires it; it will be removed in a later version.

## Transactions

Every call is a unit of work of its own: a new transaction (`TransactionScopeOption.RequiresNew`), even inside a caller's `TransactionScope`. Reads run at Repeatable Read, so one check sees one snapshot; writes run at Read Committed. A caller's rollback does **not** undo a write made through `IAuthorized`: the write has already committed. Writes to one scope run one after another (a lock on the scope); permission checks never wait for them, so a check that runs while a write is in progress uses the entries committed before it.

## What it cannot do

- Grant on one object in every domain (see scopes).
- Match actions by pattern or hierarchy.
- Resolve group membership: the role provider does.
- Combine entries across scopes: the first scope with a permission decides, so a broader grant cannot "add" to a narrower denial.

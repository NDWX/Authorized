#!/usr/bin/env bash
#
# Usage: check-package-versions.sh <project file>...
#
# Fails when a package's files changed since its current version was released, that is, when someone changed a
# package but did not raise its PackagePatchVersion (or PugAuthorizedVersion in Directory.Build.props). The publish
# workflow pushes with --skip-duplicate, which would otherwise skip that package without any error, so the change
# would never be published.
#
# A released version is recognised by its tag, <PackageId>.<PackageVersion>, which the publish workflow creates
# after publishing (see tag-package-versions.sh). A version without a tag is new and passes. The comparison covers
# the project's own folder only: a change to Directory.Build.props that raises the shared version gives every
# package a new version, so it never needs this check.

set -euo pipefail

status=0

for project in "$@"; do
	properties=$( dotnet msbuild "$project" -getProperty:PackageId -getProperty:PackageVersion )
	tag="$( jq -r '.Properties.PackageId' <<< "$properties" ).$( jq -r '.Properties.PackageVersion' <<< "$properties" )"

	if ! git rev-parse --quiet --verify "refs/tags/$tag" > /dev/null; then
		echo "$tag: new version, will be published."
	elif git diff --quiet "$tag" HEAD -- "$( dirname "$project" )"; then
		echo "$tag: already released and unchanged, will be skipped."
	else
		echo "::error file=$project::$tag was already released, but $( dirname "$project" ) has changed since. Raise its PackagePatchVersion, or PugAuthorizedVersion in Directory.Build.props."
		status=1
	fi
done

exit $status

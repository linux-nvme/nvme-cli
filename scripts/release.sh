#!/bin/bash

usage() {
    echo "Usage: release.sh [-d] [-f] [-l] [-r REMOTE] VERSION"
    echo ""
    echo "The script does all necessary steps to create a new release."
    echo ""
    echo " -d:  no documentation update"
    echo " -f:  disable all sanity checks and just do the release"
    echo " -l:  do not update library dependency"
    echo " -r:  remote to push the release to (default: origin)"
    echo ""
    echo "Note: The version number needs to match"
    echo "      '^v[0-9]+.[0-9]+(.[0-9]+)?(-rc[0-9]+)?$'"
    echo ""
    echo "example:"
    echo "  release.sh v2.1-rc0     # v2.1 release candidate 0"
    echo "  release.sh v2.1         # v2.1 release"
}

build_doc=true
update_lib_dep=true
force=false
remote=origin
branch=nvme-cli-2.x

while getopts "dflr:" o; do
    case "${o}" in
        d)
            build_doc=false
            ;;
        f)
            force=true
            ;;
        l)
            update_lib_dep=false
            ;;
        r)
            remote="${OPTARG}"
            ;;
        *)
            usage
            exit 1
            ;;
    esac
done
shift $((OPTIND-1))

VERSION=${1:-}

if [ -z "$VERSION" ] ; then
    usage
    exit 1
fi

cleanup() {
    if [ -z "${OLD_HEAD}" ] ; then
        exit
    fi
    if [ "${TAGGED}" = true ] ; then
        git tag -d "$VERSION"
    fi
    git reset --hard "${OLD_HEAD}"
    # The sanity checks ensured a clean tree, so the untracked
    # files are new pages from update-docs.sh.
    if [ "$force" = false ] ; then
        git clean -fdq -- "$doc_dir"
    fi
}

register_cleanup() {
    OLD_HEAD="$(git rev-parse HEAD)"
}

unregister_cleanup() {
    OLD_HEAD=""
}

trap cleanup EXIT

# expected version regex
re='^v([0-9]+\.[0-9]+(\.[0-9]+)?)(-rc[0-9]+)?$'

# use the version string provided from the command line
if [[ "$VERSION" =~ ${re} ]]; then
    echo "valid version $VERSION string"

    # remove the leading 'v'
    ver="${VERSION#v}"
else
    echo "invalid version string $VERSION"
    exit 1
fi

cd "$(git rev-parse --show-toplevel)" || exit 1

if [ "$update_lib_dep" = true ] && [[ -f subprojects/libnvme.wrap ]]; then
    if [ ! -e subprojects/libnvme/.git ]; then
        meson subprojects download libnvme || exit 1
    fi
    git -C subprojects/libnvme fetch --tags origin || exit 1

    # extract the version string from libnvme by using the ref
    # defined in libnvme.wrap.
    libnvme_ref=$(sed -n "s/revision = \([0-9a-z]\+\)/\1/p" subprojects/libnvme.wrap)
    libnvme_VERSION=$(git -C subprojects/libnvme describe "${libnvme_ref}")
    if [[ "${libnvme_VERSION}" =~ ${re} ]]; then
        echo "libnvme: valid version ${libnvme_VERSION} string"

        # remove the leading 'v'
        libnvme_ver="${libnvme_VERSION#v}"
    else
        echo "libnvme: invalid version string ${libnvme_VERSION}"
        echo "libnvme.wrap needs to point to a libnvme release"
        exit 1
    fi
fi

if [ "$force" = false ] ; then
    if [[ -n $(git status -s) ]]; then
        echo "tree is dirty."
        exit 1
    fi

    if [ "$(git rev-parse --abbrev-ref HEAD)" != "$branch" ] ; then
        echo "currently not on $branch branch. abort."
        exit 1
    fi
fi

if git rev-parse -q --verify "refs/tags/$VERSION" > /dev/null; then
    echo "tag $VERSION already exists. abort."
    exit 1
fi

# update all docs
doc_dir=""
if [ -d "Documentation" ]; then
    doc_dir="Documentation"
elif [ -d "doc" ]; then
    doc_dir="doc"
else
    echo "documentation directory not found"
    exit 1
fi

# Sign a throwaway commit object the way git signs the tag, so that a
# missing key or an unanswered PIN prompt shows up before the docs build.
echo "checking that git can sign, this may ask for the PIN or a touch"
if ! git commit-tree -S -m "signing test" "HEAD^{tree}" > /dev/null; then
    echo "git can't sign the release tag. abort."
    exit 1
fi

register_cleanup

if [ "$build_doc" = true ]; then
    # update documentation
    if ! ./scripts/update-docs.sh; then
        echo "failed to regenerate the documentation. abort."
        exit 1
    fi
    git add $doc_dir
    git commit -s -m "doc: Regenerate all docs for $VERSION"
fi

# update meson.build
sed -i -e "0,/[ \t]version: /s/\([ \t]version: \).*/\1\'$ver\',/" meson.build
if [[ -n "$libnvme_VERSION" ]] && [[ -f subprojects/libnvme.wrap ]]; then
    sed -i -e "s/\(dependency('libnvme', version: '>=\)\([0-9]\+\(\.[0-9]\+\)*\)/\1$libnvme_ver/" meson.build
fi

git add meson.build
git commit -s -m "Release $VERSION" || exit 1

# The signature needs a PIN or a touch in time. Don't throw the release
# commits away because one was missed.
until git tag -s -m "Release $VERSION" "$VERSION"; do
    read -p "Failed to create the tag. Try again? [Yy]" -n 1 -r
    echo
    [[ $REPLY =~ ^[Yy]$ ]] || exit 1
done
TAGGED=true
git push --atomic --dry-run "$remote" "$VERSION"^{}:"$branch" tag "$VERSION" || exit 1

read -p "All good? Ready to push changes to remote? [Yy]" -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    git push --atomic "$remote" "$VERSION"^{}:"$branch" tag "$VERSION" || exit 1
    unregister_cleanup
fi

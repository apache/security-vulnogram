const assert = require('node:assert').strict
sut = require("../custom/cve5/conf.js")

customValidators = sut.validators[1]

assert.deepEqual(customValidators(undefined, "user@pulsar.apache.org", "root.CNA_private.userslist"), [], "user list should not produce an error")
assert(customValidators(undefined, "security@pulsar.apache.org", "root.CNA_private.userslist")[0].message.endsWith("Mixing public and private lists is discouraged."))
assert(customValidators(undefined, "private@pulsar.apache.org", "root.CNA_private.userslist")[0].message.endsWith("Mixing public and private lists is discouraged."))

// Product names should not carry incubator status.
const productNameErrors = (product) => customValidators(undefined, {
    containers: { cna: { affected: [{ product: product }] } }
}, 'root').filter(e => e.path === 'root.containers.cna.affected.0.product')

assert.deepEqual(productNameErrors('Apache Commons Lang'), [])
assert.deepEqual(productNameErrors('Apache Foo Service'), [])
assert(productNameErrors('Apache Foo (incubating)')[0].message.includes('incubator status'))
assert(productNameErrors('Apache Incubator Foo')[0].message.includes('incubator status'))
assert(productNameErrors('Apache Foo incubation')[0].message.includes('incubator status'))
assert(productNameErrors('apache foo INCUBATOR')[0].message.includes('incubator status'))

// The 'pE' (product entry) validator reports a stored record whose legacy
// identifiers disagree with its Package URL. In the browser the derivation
// helper is a global from default/cve5/script.js; mock its dependencies the
// same way unittest/test.js does.
document = { addEventListener: function () {} }
window = {}
// The validator reaches these as browser globals; on the page they come from
// custom/cve5/script.js, inlined into opts.script.
global.parsePurl = require('../custom/cve5/script.js').parsePurl
global.purlToLegacyIdentifiers = require('../custom/cve5/script.js').purlToLegacyIdentifiers
global.isGitboxRepo = require('../custom/cve5/script.js').isGitboxRepo
global.titleNamesProduct = require('../custom/cve5/script.js').titleNamesProduct
global.getProductListNoVendor = require('../custom/cve5/script.js').getProductListNoVendor

// The root validator warns about a title that names the product,
// which is prepended on publication.
const titleWarnings = (title) => customValidators(undefined, {
  containers: { cna: { title: title, affected: [{ product: 'Apache Example' }] } }
}, 'root').filter(e => e.path === 'root.containers.cna.title')
assert.equal(titleWarnings('Apache Example: Something').length, 1)
assert.equal(titleWarnings('Something in Apache Other').length, 1, 'any Apache word counts')
assert.equal(titleWarnings('A very long title that only mentions late the Apache word').length, 1, 'the whole title counts')
assert.equal(titleWarnings('Something in Example').length, 0, 'only the Apache word counts')
assert.equal(titleWarnings('Connection leak in ApacheHttpClient.execute()').length, 0, 'an identifier is not the product')

// CVE.org rejects a title over 256 characters, counted after the product
// names are prepended on publication.
const lengthErrors = (title, products) => customValidators(undefined, {
  containers: { cna: { title: title, affected: products.map(p => ({ product: p })) } }
}, 'root').filter(e => e.path === 'root.containers.cna.title' && e.message.includes('CVE.org rejects'))
const fourProducts = ['Apache Example One', 'Apache Example Two', 'Apache Example Three', 'Apache Example Four']
const prefix = fourProducts.join(', ') + ': '
assert.equal(lengthErrors('x'.repeat(256 - prefix.length), fourProducts).length, 0, 'exactly 256 is allowed')
assert.equal(lengthErrors('x'.repeat(257 - prefix.length), fourProducts).length, 1, 'the prefix counts')
assert(lengthErrors('x'.repeat(257 - prefix.length), fourProducts)[0].message.includes('257 characters'))
assert.equal(lengthErrors('x'.repeat(256 - 'Apache Example: '.length), ['Apache Example']).length, 0)
assert.equal(lengthErrors('x'.repeat(257 - 'Apache Example: '.length), ['Apache Example']).length, 1)
assert.equal(lengthErrors('Apache ' + 'x'.repeat(249), fourProducts).length, 0, 'no prefix when the title names Apache: 256')
assert.equal(lengthErrors('Apache ' + 'x'.repeat(250), fourProducts).length, 1, 'no prefix when the title names Apache: 257')
assert.equal(lengthErrors('x'.repeat(200), ['Apache Example', 'Apache Example']).length, 0, 'a repeated product is listed once')

// The purl checks now live in the ASF validator, not the default one.
const productValidator = require('../custom/cve5/conf.js').validators[1]
const mismatches = (product) => productValidator({ id: 'pE' }, product, 'root.containers.cna.affected.0')
    .filter(e => e.message.startsWith('Does not match the Package URL'))

const maven = {
  vendor: 'Apache Software Foundation',
  product: 'Commons Lang',
  packageURL: 'pkg:maven/org.apache.commons/commons-lang3',
  collectionURL: 'https://repo.maven.apache.org/maven2',
  packageName: 'org.apache.commons:commons-lang3'
}

// Consistent record: nothing to report.
assert.deepEqual(mismatches(maven), [])

// Legacy fields left empty are not a mismatch; the vendor/product rule covers those.
assert.deepEqual(mismatches(Object.assign({}, maven, { collectionURL: undefined, packageName: undefined })), [])

// A stored packageName that disagrees with the purl.
const badName = mismatches(Object.assign({}, maven, { packageName: 'commons-lang3' }))
assert(badName.length === 1)
assert(badName[0].path === 'root.containers.cna.affected.0.packageName')
assert(badName[0].message.includes('org.apache.commons:commons-lang3'))

// A stored collectionURL that disagrees with the purl.
const badUrl = mismatches(Object.assign({}, maven, { collectionURL: 'https://pypi.python.org' }))
assert(badUrl.length === 1)
// Compare the whole message rather than searching it for a URL: a substring
// check trips CodeQL's incomplete-URL-sanitization rule, and pulling the URL
// back out of a quoted message is easy to get wrong.
assert.equal(badUrl[0].message,
  'Does not match the Package URL: expected "' + maven.collectionURL + '"')
assert(badUrl[0].path === 'root.containers.cna.affected.0.collectionURL')

// Both wrong at once.
assert(mismatches(Object.assign({}, maven, { collectionURL: 'https://pypi.python.org', packageName: 'nope' })).length === 2)

// A purl we deliberately do not map derives nothing, so it can never mismatch.
assert.deepEqual(mismatches({
  vendor: 'n/a', product: 'n/a',
  packageURL: 'pkg:generic/openssl',
  collectionURL: 'https://example.org/packages',
  packageName: 'openssl'
}), [])

// No purl at all: the legacy fields are the only source of truth.
assert.deepEqual(mismatches({
  vendor: 'n/a', product: 'n/a',
  collectionURL: 'https://pypi.python.org', packageName: 'django'
}), [])

// The CVE 5 schema: "The Package URL MUST NOT include a version."
const versionErrors = (product) => productValidator({ id: 'pE' }, product, 'root.containers.cna.affected.0')
    .filter(e => e.message === 'The Package URL must not include a version')

const versioned = Object.assign({}, maven, {
  packageURL: 'pkg:maven/org.apache.commons/commons-lang3@3.12.0'
})

// A version is reported...
const versionErr = versionErrors(versioned)
assert(versionErr.length === 1)
assert(versionErr[0].path === 'root.containers.cna.affected.0.packageURL')

// ...but the legacy identifiers are still derived from it, so a versioned purl
// does not also produce a spurious mismatch.
assert.deepEqual(mismatches(versioned), [])

// Without a version there is nothing to report.
assert.deepEqual(versionErrors(maven), [])

// Qualifiers and a subpath are legitimate; only the version is forbidden.
assert.deepEqual(versionErrors(Object.assign({}, maven, {
  packageURL: 'pkg:maven/org.apache.commons/commons-lang3?type=pom'
})), [])
assert.deepEqual(versionErrors({
  vendor: 'ASF', product: 'X',
  packageURL: 'pkg:golang/google.golang.org/genproto#googleapis/api/annotations',
  collectionURL: 'https://golang.org/pkg', packageName: 'google.golang.org/genproto'
}), [])

// Not a purl at all: no version complaint.
assert.deepEqual(versionErrors(Object.assign({}, maven, { packageURL: 'not-a-purl' })), [])

// The source code repository, when given, must be an ASF GitBox URL.
const repoErrors = (repo) => productValidator({ id: 'pE' }, Object.assign({}, maven, { repo: repo }), 'root.containers.cna.affected.0')
    .filter(e => e.path === 'root.containers.cna.affected.0.repo')

assert.deepEqual(repoErrors(undefined), [])
assert.deepEqual(repoErrors('https://gitbox.apache.org/repos/asf/commons-lang.git'), [])
// Forms that git cannot clone: the gitweb query, a deeper path, a fragment.
assert(repoErrors('https://gitbox.apache.org/repos/asf?p=commons-lang.git').length === 1)
assert(repoErrors('https://gitbox.apache.org/repos/asf/commons-lang.git?p=x').length === 1)
assert(repoErrors('https://gitbox.apache.org/repos/asf/commons-lang.git/tree').length === 1)
assert(repoErrors('https://gitbox.apache.org/repos/asf/commons-lang.git#main').length === 1)
assert(repoErrors('https://github.com/apache/commons-lang').length === 1)
assert(repoErrors('http://gitbox.apache.org/repos/asf/commons-lang.git').length === 1)
assert(repoErrors('https://gitbox.apache.org.example.com/repos/asf/commons-lang.git').length === 1)
assert(repoErrors('https://gitbox.apache.org/repos/asf/').length === 1)
// The .git suffix is required, and needs a name before it.
assert(repoErrors('https://gitbox.apache.org/repos/asf/commons-lang').length === 1)
assert(repoErrors('https://gitbox.apache.org/repos/asf/.git').length === 1)
assert(repoErrors('not a url').length === 1)

// The Package URL can be required per deployment. Off by default.
global.requirePackageURL = false
assert.deepEqual(productValidator({ id: 'pE' }, {}, 'root.containers.cna.affected.0')
    .filter(e => e.message === 'Package URL is required'), [])
global.requirePackageURL = true
assert(productValidator({ id: 'pE' }, {}, 'root.containers.cna.affected.0')
    .some(e => e.path === 'root.containers.cna.affected.0.packageURL' &&
        e.message === 'Package URL is required'))
assert.deepEqual(productValidator({ id: 'pE' }, { packageURL: 'pkg:generic/openssl' }, 'root.containers.cna.affected.0')
    .filter(e => e.message === 'Package URL is required'), [])
global.requirePackageURL = false

const cve5Schema = require('../models/set')('cve5').schema
assert.equal(cve5Schema.properties.containers.properties.cna.properties.problemTypes.minItems, 1,
    'editor problemTypes must keep one row')
assert.equal(cve5Schema.definitions.cnaPublishedContainer.properties.problemTypes.minItems, 1,
    'published container problemTypes must keep one row')

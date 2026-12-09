var conf = require('../../config/conf');
module.exports = {
    conf: {
        uri: '/cve5/?state=RESERVED,DRAFT,REVIEW,READY',        
        name: 'CVE 5.0',
        shortcuts: ["","",""],
    },
    facet: {
        ID: { showDistinct: false },
        CVSS: { hideColumn: true },
        Advisory: { hideColumn: true },
        product: { chart: false },
        ym: { chart: false },
        owner: {bulk: false, class: '',enum: '' },
        state: { path: 'body.CNA_private.state',
                 bulk: false,
                 "enum": [
                     "RESERVED",
                     "DRAFT",
                     "REVIEW",
                     "READY",                            
                     "PUBLIC",
                     "REJECTED",
                 ],
                 icons: {
                     RESERVED: 'inbox',
                     DRAFT: 'edit',
                     REVIEW: 'eye',
                     READY: 'wait',
                     PUBLIC: 'closed',
                     REJECTED: 'no'
                 }
               },
        type: {hideColumn: true, bulk: false, tabs: false},
        cveState: {hideColumn: true, tabs: false},
        cvss: {hideColumn: true},
        defect: { hideColumn: true},
        date: { hideColumn: true},        
        severity: {chart: false},
        date: {hideColumn: true, bulk: false},
        discovery: {chart: false, hideColumn: true, bulk: false},
        Defect: {hideColumn: true},
    },
    schema: {
        "definitions": {
            "CNA_private": {
                "properties": {
                    "state": {
                        "enum": [
                            "RESERVED",
                            "DRAFT",
                            "REVIEW",
                            "READY",                            
                            "PUBLIC",
                            "REJECTED",
                        ],
                    }
                }
            },
            "cveId" : {
                "options": {
                    "inputAttributes": {
                        "placeholder": "CVE-yyyy-nnnnn as allocated to you by ASF Security",
                    },
                }
            },
            "orgId" : {
                "template": conf.cveorgid
            },
            "cnaPublishedContainer": {
                "properties": {
                    "problemTypes": {
                        "minItems": 1
                    },
                    "descriptions": {
                        "default": {
                            "value": "[PROBLEMTYPE] in [COMPONENT] in [VENDOR] [PRODUCT] [VERSION] on [PLATFORMS] allows [ATTACKER] to [IMPACT] via [VECTOR].\nUsers are recommended to upgrade to version [FIXED_VERSION], which fixes this issue.",
                            "supportingMedia": [ {
                                "value": "[PROBLEMTYPE] in [COMPONENT] in [VENDOR] [PRODUCT] [VERSION] on [PLATFORMS] allows [ATTACKER] to [IMPACT] via [VECTOR].<br>Users are recommended to upgrade to version [FIXED_VERSION], which fixes this issue."
                            } ]
                        },
                    }
                }
            }
        },
        
        "title":" ",
        "properties": {
            "cveMetadata": {
                "cveId": { },
                "properties": {
                    "cveId": {
                        "links": [],
                    },
                }
            },
            "CNA_private": {
                title: " ",
                "properties": {
                    "emailed": {
                        "options": {
                            "hidden": "true"
                        }
                    },
                    "projecturl": {
                        "options": {
                            "hidden": "true"
                        }
                    },                                        
                    "owner": {
                        "title": "Apache PMC",
                        "format": "",
                    },
                    "userslist": {
                        "title": "This is your project list such as users@ where you also want security announcement emails go to.  More than one list is okay, separate with commas",
                        "type": "string",
                        "options": {
                            "xhidden": "true"
                        }
                    },
                    "internal_references": {
                        "title": "Internal references: optional references for this issue that are not secret but also not useful outside of the ASF.",
                        "type": "array",
                        "format": "table",
                        "items": {
                            "type": "string",
                            "format": "uri"
                        }
                    },
                    "state": {
                        "title": "State. Use DRAFT when you are working on the advisory. Move to READY when you want this published live and it will notify ASF Security. Set to REVIEW if you would like any help from ASF Security reviewing this entry.",
                        "enum": [
                            "RESERVED",
                            "DRAFT",
                            "REVIEW",
                            "READY",                            
                            "PUBLIC",
                            "REJECTED",
                        ],
                        icons: {
                            RESERVED: 'inbox',
                            DRAFT: 'edit',
                            REVIEW: 'eye',
                            READY: 'cal',
                            PUBLIC: 'closed',
                            REJECTED: 'no'
                        }        ,                
                        "default": "RESERVED",
                    },
                    "todo": {
                        "options": {
			    "hidden": "true"
                        }
                    },
                    "type": {
                        "options": {
			    "hidden": "true"
                        }
                    }                    
                }
            },
            "containers": {
                "properties": {                
                    "cna": {
                        "properties": {
                            "providerMetadata": {
                                "properties": {
                                    "orgId": {
                                        "template": conf.cveorgid
                                    },
                                }
                            },
                            "title": {
                                "title": "Title (Short issue description, also used in email subject lines)",
                                "options": {
                                    "inputAttributes": {
                                        "placeholder": "e.g. HTTP/2 denial of service (this is used for email subject)"
                                    }
                                }
                            },
                            "datePublic": {
                                "options": {
                                    "hidden": "true"
                                }                                
                            },
                            "problemTypes": {
                                "minItems": 1,
                                "items": {
                                    "properties": {
                                        "descriptions": {
                                            "items": {
                                                "properties": {
                                                    "description": {
                                                        "options": {
                                                            "inputAttributes": {
                                                                "placeholder": "Vulnerability type: can be a pull-down CWE or free text"
                                                            }
                                                        },
                                                        "$ref": "js/cwe-all.json"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                            "impacts": {
                                "options": {
                                    "hidden": "true"
                                },
                                "default": [],
                            },
                            "source": {
                                title: "ASF-specific details",
                                "properties": {
		                    "defect": {
                                        "options": {
                                            "grid_columns": 8,
                                            "inputAttributes": {
			                        "placeholder": "Project specific bug ids e.g. TOMCAT-522 (optional, this is not used for the Mitre entry)"
                                            }
                                        }
                                    },
                                    "advisory": {
                                        "options": {
                                            "inputAttributes": {
			                        "placeholder": "Project specific advisory id e.g. TOMCAT-2019-12 (optional, this is not used for the Mitre entry)",
                                            }
                                        }
		                    },
                                    "discovery": {
                                        "title": "Source of vulnerability discovery (optional)",
                                        "enum": [
                                            "INTERNAL", "EXTERNAL", "UNKNOWN"
                                        ],
                                        "options": {
                                            "enum_titles": [
                                                "internal", "external", "undefined"
                                            ]
                                        }
		                    },                                    
                                }
                            },
                            "affected": {
                                "items":{
		                    "properties": {
		                        "vendor": {
                                            "default": "Apache Software Foundation",
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                        // json-editor drops an optional property that is missing from a document set after load (realtime, drafts),
                                        // and an empty string is missing.
                                        // A boolean required keeps the editor and reports a missing product name,
                                        // which is wanted: the vendor is hidden, so the product name alone identifies the entry.
                                        "product": {
                                            "required": true,
                                            "options": {
                                                "grid_columns": 4,
                                                "inputAttributes": {
                                                    "placeholder": "eg., Apache Tomcat"
                                                }
                                            }
                                        },
                                        "platforms": {
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                        // The legacy identifiers are derived from the Package URL on publication, if they are empty,
                                        // so they are hidden while empty and shown, as a pair, once the record carries either.
                                        // hideWhenEmpty selects the editor in asfpreload.js; its value groups the fields.
                                        "collectionURL": {
                                            "title": "Package collection URL (if applicable)",
                                            "options": {
                                                "hideWhenEmpty": "legacy",
                                                "grid_columns": 4,
                                                "inputAttributes": {
                                                    "placeholder": "ecosystem, e.g. Maven, PyPI, etc"
                                                }
                                            },
                                            "examples": [
                                                "https://repo.maven.apache.org/maven2",
                                                "https://pypi.python.org",
                                                "https://rubygems.org",
                                                "https://crates.io",
                                                "https://cpan.org/modules"
                                            ]
                                        },
                                        "packageName": {
                                            "options": {
                                                "hideWhenEmpty": "legacy",
                                                "grid_columns": 4,
                                                "inputAttributes": {
                                                    "placeholder": "e.g. org.apache.commons:commons-config"
                                                }
                                            }
                                        },
                                        "packageURL": {
                                            "options": {
                                                // The legacy fields are hidden and derived, so say where they come from.
                                                "infoText": "Package collection URL and Package name are derived from this when the record is published.",
                                                // 4 + 8 fills the 12-column grid row, so the purl sits beside the product name.
                                                "grid_columns": 8,
                                                // Selects the purlString editor in asfpreload.js.
                                                "purlAutofill": true
                                            }
                                        },
                                        "versions": {
                                            "items":{
		                                "properties": {
                                                    "status": { },
                                                    "version": { },
                                                    "lessThan": { },
                                                    "lessThanOrEqual": { },
                                                    "changes": {
                                                        "options": {
                                                            "hidden": "true",
                                                        }                                                        
                                                    },
                                                    "versionType": {
                                                       "default": "semver",
                                                    },
                                                },
                                            },
                                        },
                                        "defaultStatus": {
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                        // Shown only on a record that carries it; it must point to GitBox.
                                        "repo": {
                                            "options": {
                                                "hideWhenEmpty": "repo",
                                                "inputAttributes": {
                                                    "placeholder": "https://gitbox.apache.org/repos/asf/<repository>.git"
                                                }
                                            }
                                        },
                                        "modules": {
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                        "programFiles": {
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                        "programRoutines": {
                                            "options": {
                                                "hidden": "true",
                                            }
                                        },
                                    }
                                }
                            },
                            "cpeApplicability": {
                                "options": {
                                    "hidden": "true",
                                }
                            },
                            "descriptions": {
				"title": "CVE Description: Please also include the product and version information in the description itself",       
                                "items": {
                                    "description": {
                                        "title": "test1",
                                    },
                                    "options": {
                                        "inputAttributes": {
                                            "placeholder": "e.g. Apache Tomcat HTTP/2 denial of service (this is used for email subject)"
                                        }                                        ,
                                    },
			            "properties": {
				        "value": {
				            "title": "description: Note that Mitre request that we please include the product and version information in the description itself as well as in the version section line in our submissions)",
				            "description": "e.g. While investigating bug 60718, it was noticed that some calls to application listeners in Apache Tomcat versions 9.0.0.M1 to 9.0.0.M17, 8.5.0 to 8.5.11, 8.0.0.RC1 to 8.0.41 and 7.0.0 to 7.0.75 did not use the appropriate facade object. When running an untrusted application under a SecurityManager, it was therefore possible for that untrusted application to retain a reference to the request or response object and thereby access and/or modify information associated with another web application.",
                                            "options": {
                                                "inputAttributes": {
                                                    "placeholder": "e.g. Apache Tomcat HTTP/2 denial of service (this is used for email subject)"
                                                }                                        ,
                                            },
                                        }
                                    }
                                }
                            },
                            "references": {
                                "title" : "References: use 'vendor-advisory' tag for pointer to ASF mailing list announcement once public",
                                "minItems": 0,
                            },
                            "metrics": {
                                "title":"Metrics. A text severity rating is required (additional CVSS rating is optional)",
                                "items": {
                                    "oneOf": [
                                        { "required": ["format", "scenarios", "cvssV4_0"], "title": "CVSS 4.0" },
                                        { "required": ["format", "scenarios", "cvssV3_1"], "title": "CVSS 3.1 (Obsolete)" },
                                        { "required": ["other"], "title": "ASF severity rating" },
                                    ],
                                    "properties": {
                                        "scenarios": {
                                          "options": {
                                            "hidden": true
                                          }
                                        },
                                        "other": {
                                            "title": "Text version of Severity level",
                                            "links": [ {
                                                "class": "lbl vgi-ext",
                                                "place": "container",
                                                "href": "'https://security.apache.org/blog/severityrating/'",
                                                "rel": "'Unless otherwise specified, you can use the default ASF low/moderate/important/critical rating system'"
                                            } ],
                                            "properties": {
                                                "type" : {
                                                    "default": "Textual description of severity",
                                                    "options": {
                                                        "hidden": "true",
                                                    }
                                                },
                                                "content": {
                                                    "title": " ",
                                                    "properties": {
                                                        "text": {
                                                            "title": " ",
                                                            "type": "string",
                                                            "default": "",
                                                            "examples": ["low","moderate","important","critical"],
                                                            "options": {
                                                                "inputAttributes": {
                                                                    "placeholder": "Use pulldown or free text"
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    },
                                },
                                "default": [
                                    {
                                        "other": {
                                            "type": "Textual description of severity",
                                            "content": {
                                                "text":""
                                            }
                                        }
                                    }
                                ],
                                "minItems": 1,
                            },
                            "configurations": {
                                "options": {
                                    "hidden": true
                                }
                            },
	                        "workarounds": {
                                "options": {
                                    "hidden": true
                                }
	                        },
                            "solutions": {
                                "title":"Information about solutions or remediations available (optional, such as 'upgrade to version 5')",
                                "options": {
			            "hidden": "true"
                                }                                
                            },
                            "exploits": {
                                "options": {
			            "hidden": "true"
                                }
                            },
                            "timeline": {},
                            "credits": {
                                "title": "Credits (optional, please use if externally reported issue)",
                            },
                            "tags": {
                                "title": "Tags (optional, only 'unsupported-when-assigned' is relevant for Apache)"
                            },
                            "taxonomyMappings": {
                                "options": {
			            "hidden": "true"
                                }
                            },
                            "x_generator": {},
                        }
                    },
                    "adp": {
                        "options": {
			    "hidden": "true"
		        }
                    }
                }
            },
        }
    },
    validators: [
        conf.validators,
        function (schema, value, path) {
            var errors = [];
            // A product entry: the Package URL can be required per deployment.
            // requirePackageURL is a global from views/edit.pug.
            if (schema && schema.id == 'pE' && typeof requirePackageURL !== 'undefined' &&
                requirePackageURL && value && !value.packageURL) {
                errors.push({
                    path: path + '.packageURL',
                    property: 'format',
                    message: 'Package URL is required'
                });
            }
            // A product entry: check the Package URL against the legacy
            // identifiers derived from it. purlToLegacyIdentifiers and parsePurl
            // are globals from custom/cve5/script.js.
            if (schema && schema.id == 'pE' && value.packageURL &&
                typeof parsePurl === 'function' && typeof purlToLegacyIdentifiers === 'function') {
                // The CVE 5 schema states the Package URL MUST NOT include a
                // version; the affected versions belong in `versions`.
                var purl = parsePurl(value.packageURL);
                if (purl && purl.version) {
                    errors.push({
                        path: path + '.packageURL',
                        property: 'format',
                        message: 'The Package URL must not include a version'
                    });
                }
                // The legacy identifiers are derived on publication and hidden
                // in the editor while empty. They are only present, and therefore
                // only visible, on a record that already carried them - report a
                // mismatch rather than silently republishing something inconsistent.
                var derived = purlToLegacyIdentifiers(value.packageURL);
                if (derived) {
                    ['collectionURL', 'packageName'].forEach(function (field) {
                        if (value[field] && value[field] !== derived[field]) {
                            errors.push({
                                path: path + '.' + field,
                                property: 'format',
                                message: 'Does not match the Package URL: expected "' +
                                    derived[field] + '"'
                            });
                        }
                    });
                }
            }
            // A product entry: the source code repository must be an ASF GitBox URL.
            // isGitboxRepo is a global from custom/cve5/script.js.
            if (schema && schema.id == 'pE' && value.repo &&
                typeof isGitboxRepo === 'function' && !isGitboxRepo(value.repo)) {
                errors.push({
                    path: path + '.repo',
                    property: 'format',
                    message: 'The repository must be a https://gitbox.apache.org/repos/asf/<repository>.git URL'
                });
            }
            if (path == 'root') {
                if (value && value.CNA_private && value.CNA_private.state && value.containers.cna.references) {
                    var asf = 0;
                    for (ref of value.containers.cna.references) {
                        if (ref.tags && ref.tags.includes("vendor-advisory") && ref.url && ref.url.includes("apache.org/")) {
                            asf+=1;
                        }
                    }
                    if (asf == 0 && value.CNA_private.state == 'PUBLIC') {
                        errors.push({path: path, property: 'format', message: 'In state PUBLIC you must include a vendor-advisory reference pointing to your advisory or mailing list post at an apache.org URL'});
                    }
                }
                // The product names are prepended to the title on publication,
                // unless titleNamesProduct (a global from custom/cve5/script.js) finds them already there.
                if (value && value.containers && value.containers.cna && value.containers.cna.title &&
                    titleNamesProduct(value.containers.cna.title)) {
                    errors.push({path: "root.containers.cna.title", property: 'format', message: 'The title does not need to contain the product name: it will be prepended automatically'});
                }
                // CVE.org rejects a title over 256 characters, and only with a generic
                // "cnaContainer JSON schema validation FAILED". Check the title as it will
                // be published, with the product names prepended (getProductListNoVendor
                // is a global from custom/cve5/script.js).
                // The limit is a literal: validators are serialized into the page with toString().
                if (value && value.containers && value.containers.cna && value.containers.cna.title) {
                    const MAX_PUBLISHED_TITLE_LENGTH = 256;
                    const cna = value.containers.cna;
                    const published = titleNamesProduct(cna.title) || !Array.isArray(cna.affected)
                        ? cna.title
                        : getProductListNoVendor(value) + ": " + cna.title;
                    if (published.length > MAX_PUBLISHED_TITLE_LENGTH) {
                        errors.push({path: "root.containers.cna.title", property: 'format', message: 'The title as published to CVE.org' + (published === cna.title ? '' : ', with the product names prepended,') + ' is ' + published.length + ' characters; CVE.org rejects titles longer than ' + MAX_PUBLISHED_TITLE_LENGTH + '. Shorten the title.'});
                    }
                }
                if (value && value.containers && value.containers.cna && value.containers.cna.affected) {
                    for (let i = 0; i < value.containers.cna.affected.length; i++) {
                        const affected = value.containers.cna.affected[i]
                        if (affected.product && /incubat(or|ion|ing)/i.test(affected.product)) {
                            errors.push({path: "root.containers.cna.affected." + i + ".product", property: 'format', message: 'Do not include incubator status in the product name: use the name the project will keep after graduation'})
                        }
                        if (affected.collectionURL && affected.collectionURL.includes("maven")) {
                            if (!affected.packageName || !affected.packageName.includes(":")) {
                                errors.push({path: "root.containers.cna.affected." + i + ".packageName", property: 'format', message: "Specify the package name in the format 'groupId:artifactId'"})
                            }
                        }
                    }
                }
            } else if (path.startsWith('root.containers.cna.references')) {
                if (value.url != undefined) {
                    try {
                        const url = new URL(value.url);
                        if (url.hostname == "dist.apache.org") {
                            errors.push({path: "root.containers.cna.references", property: 'format', message: 'Do not use dist.apache.org, this should be dlcdn.apache.org'});
                        } else if (url.hostname == "cveprocess.apache.org") {
                            errors.push({path: "root.containers.cna.references", property: 'format', message: 'Do not link to cveprocess.apache.org, this is an internal tool'});
                        } else if (url.hostname == "downloads.apache.org") {
                            errors.push({path: "root.containers.cna.references", property: 'format', message: 'Do not use downloads.apache.org, this should be dlcdn.apache.org'});
                        } else if (value.tags && value.tags.includes("vendor-advisory") && (!url.hostname.endsWith("apache.org") || url.pathname == "/")) {
                            errors.push({path: "root.containers.cna.references", property: 'format', message: 'vendor-advisory tag must point to a URL at apache.org'});
                        }
                    } catch (error) {
                        // Fine, don't validate until the URL is valid
                    }
                }
            } else if (path.startsWith('root.containers.cna.metrics') && path.endsWith(".other")) {
                if (!value.content) {
                    errors.push({path: path.replaceAll(".other", "") + ".oneOf[2].other.content.text", property: 'format', message: 'Severity level is required'});
                }
            } else if (path.startsWith('root.CNA_private.userslist')) {
                value.trim().split(/[ ,]+/).forEach(address => {
                    if (address == "announce@apache.org") {
                        errors.push({path: 'root', property: 'format', message: 'Do not add announce@apache.org to the mailinglists, it will be included automatically.'})
                    } else if (address == "oss-security@lists.openwall.com") {
                        errors.push({path: 'root', property: 'format', message: 'Do not add oss-security to the mailinglists, it will be notified separately.'})
                    } else if (!address.endsWith('.apache.org')) {
                        errors.push({path: 'root', property: 'format', message: 'Notification list is not an ASF list.'})
                    } else if (address.startsWith('security@') || address.startsWith('private@')) {
                        errors.push({path: 'root', property: 'format', message: 'Do not notify private lists: notifications should go to public lists. Mixing public and private lists is discouraged.'})
		    }
                })
            }
            return errors;
        }
    ],
}

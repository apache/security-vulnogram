// ASF Feature changelog from v4 to v5 (asf010 branch)
//
// - Fixed logic error in email sending button
// - Email can only be sent if document validates with no errors
// - Ability to edit the announcement email entry, it populates when CVE is allocated now (or if blank)
// - Checks for bad URLs, correct use of apache.org vendor URLs in references
// - If wrong URL /cve or /cve5 is used it will redirect
// - Has a non-auth /publicjson/CVE-id endpoint to grab the (full) JSON of only public issues (not for public use, for ASF etc)
// - Requirement for severity level
//

const { v4: uuidv4 } = require('uuid');
const request = require('request');
const express = require('express');
const { isDeepStrictEqual } = require('node:util');
const conf = require('../config/conf');
const email = require('../customRoutes/email.js');
const docModel = require('../models/doc');
const tokenauthorize = require('./tokenauthorize.js');

async function asfemaillists (req, res) {
    var emaillist = await new Promise( xres => { self.getemaillistforpmc(req.query.pmc, xres)});    
    res.send(emaillist)
}

async function asfpublicjsonlist(req, res) {
    let Document4 = docModel('cves')
    var r4 = await Document4.aggregate([
        { $match: { 'body.CVE_data_meta.STATE': 'PUBLIC' }},
        { $project: {
            ID: '$body.CVE_data_meta.ID',
            title: '$body.CVE_data_meta.TITLE',
            state: '$body.CVE_data_meta.STATE',
            updated: '$updatedAt',
            owner: '$body.CNA_private.owner'
        }}
    ]);

    let Document5 = res.locals.docs.cve5.Document;
    var r5 = await Document5.aggregate([
        { $match: { 'body.CNA_private.state': 'PUBLIC' }},
        { $project: {
            ID: '$body.cveMetadata.cveId',
            title: '$body.containers.cna.title',
            state: '$body.CNA_private.state',
            updated: '$updatedAt',
            owner: '$body.CNA_private.owner'
        }}
    ]);

    res.json([
      ...await r4.toArray(),
      ...await r5.toArray()
    ])
}

const nodoc = {"error":"nodoc"};

async function asfpublicjson(req, res) {
    const ids = req.params.id.match(RegExp('CVE-[0-9-]+', 'img'));
    if (!ids?.[0]) return res.json(nodoc)

    const cve5doc = await res.locals.docs.cve5.Document.findOne({
        "body.cveMetadata.cveId": ids[0]
    });
    if (cve5doc?.body?.CNA_private?.state === "PUBLIC") {
        return res.json(cve5doc.body);
    }

    let Document4 = docModel('cves');
    const cve4doc = await Document4.findOne({
        "body.CVE_data_meta.ID": ids[0]
    });
    if (cve4doc?.body?.CVE_data_meta?.STATE === "PUBLIC") {
        return res.json(cve4doc.body);
    }

    return res.json(nodoc)
}

function asflogout (req, res) {
    req.logout(function(err) {
        if (err) {
            return next(err);
        }
        req.session.returnTo = null;
        res.redirect(conf.oauth_end_session_endpoint);
    });
}

function asflogin (req, res) {
    const sess = req.session;
    const our_endpoint = conf.oauth_redirect_uri || "https://"+req.get('host')+"/users/login";
    if (req.query.code) {
        if (req.query.state != sess.state) {
            res.send("auth is broken");
            return;
        }
        console.log(conf.oauth_token_endpoint)
        request.post(conf.oauth_token_endpoint, {
            'auth': {
                'user': conf.oauth_client_id,
                'pass': conf.oauth_client_secret,
                'sendImmediately': true
             },
             'form': {
                 'grant_type': "authorization_code",
                 'redirect_uri': our_endpoint,
                 'code': req.query.code
             },
             'json': true
        }, (err, cbres, body) => {
            if (err) {res.send("Failed to exchange token:" + err);return;}
            if (cbres.statusCode != 200) {res.send(`Response code ${cbres.statusCode} while exchanging token, response body: ${body}`);return;}
            const id_token = body.id_token
            const id = JSON.parse(Buffer.from(id_token.split(".")[1], 'base64url'))
            // We trust the TLS connection to the auth server for now,
            // so no id signature validation. Might be something to add
            // in the future.
            if (id.aud != conf.oauth_client_id) {
                console.log(`Unexpected client id: expected ${conf.oauth_client_id} got ${id.aud}`);
                res.send("auth is broken");
                return;
            }
            if (id.iss != conf.oauth_issuer) {
                console.log(`Unexpected issuer: expected ${conf.oauth_issuer} got ${id.iss}`);
                res.send("auth is broken");
                return;
            }
            if (id.exp * 1000 < Date.now()) {
                console.log(`Token expired: ${id.exp * 1000} < ${Date.now()}`);
                res.send("auth is broken");
                return;
            }
            const projects = id.groups.filter((group) => group.indexOf("-") == -1);
            const pmcs = id.groups
                .filter((group) => group.endsWith("-pmc"))
                .map((group) => group.replaceAll("-pmc", ""));
            // TODO don't see an obvious field?
            const username = id.nickname;
            for (var i=0; i< projects.length; i++) {
                if (!pmcs.includes(projects[i])) {
                    // we're a committer to project, but not in the PMC
                    if (conf.pmcswithsecurityemails.includes(projects[i])|| projects[i] == "security") {
                        // but this project has a security list
                        console.log("User "+username+" is committer to "+projects[i]+" but not PMC, allowed");
                        pmcs.push(projects[i]);
                    } else {
                        console.log("User "+username+" is committer to "+projects[i]+" but not PMC, ignored");
                    }
                }
            }
            sess.user = {username, email:id.email, name:id.given_name, pmcs:pmcs};
            if (sess.returnTo) {
                res.redirect(req.session.returnTo);
                delete req.session.returnTo;
            } else {
                res.redirect("/");
            }
            console.log(id);
        })
    } else {
        delete sess.user;
        sess.state = uuidv4();
        const authorizationUrl = `${conf.oauth_authorization_endpoint}?client_id=${conf.oauth_client_id}&response_type=code&scope=openid profile email&state=${sess.state}&redirect_uri=${encodeURIComponent(our_endpoint)}`;
        res.redirect(authorizationUrl)
    }
}

function token(req, res) {
    if (!req.session.token) {
        req.session.token = uuidv4();
    }
    // Fill in what is missing rather than starting over: a token issued
    // through /users/token/authorize lives in the same map and must survive
    // a later visit to this page.
    req.session.tokens = req.session.tokens || {};
    const ops = [ "allocate", "write", "read" ];
    for (const pmc of req.user.pmcs) {
        req.session.tokens[pmc] = req.session.tokens[pmc] || {};
        for (const op of ops) {
            req.session.tokens[pmc][op] = req.session.tokens[pmc][op] || uuidv4();
        }
    }
    res.render('token', {
      token: req.session.token,
      pmcs: req.user.pmcs,
      tokens: req.session.tokens
    });
}

// If you are in security pmc allow you to specify a different pmc for testing

function setpmc(req, res) {
    if (req.isAuthenticated()) {
	const groups = req.user.pmcs;
	if (groups.includes(conf.admingroupname)) {
	    if (req.query.pmc) {
		req.session.user.pmcs = req.query.pmc.split(',');
		res.json({"result":"ok"});
	    } else {
		res.json({"error":"no pmc given"});
	    }
	} else {
            res.json({"error":"you are not in "+conf.admingroupname+" pmc"});
	}
    }
}

function usersmejson (req, res) {
    if (req.isAuthenticated()) {
        res.json({
            default: req.user.email,
            value: req.user.email,
        });
    }
}

function usersprofile (req,res) {
    // This ignores the username from the request and takes it
    // from the validated authentication, so no need to validate
    // req.params.id against conf.usernameRegex
    const user = req.user;
    user.group = user.pmcs;
    res.render('users/view', {
        title: 'Profile: ' + user.username,
        profile: user,
        admin: user.group.includes(conf.admingroupname),
        page: 'users',
    });
}

function userslist (req,res) {
    res.render('blank');
}

function cvenew (req,res,next) {
//    var pmcs = req.user.pmcs;
//    if (pmcs.includes(conf.admingroupname)) {
//        next();
//    } else {
	res.redirect("/allocatecve");
//    }
}

// If we are in security team then allow you to assign the CVE to any PMC
// otherwise give a radio list of the PMCs you are part of

function userslistjson (req, res) {
    if (req.isAuthenticated()) {
	const groups = req.user.pmcs;

	if (groups && groups.includes(conf.admingroupname)) {
            res.json({
		"description": "lower case pmc name to assign this to",
		"options": {"grid_columns":12},
	    });
	} else {
            res.json({
		enum: groups,
		format: "radio",
		options: {enum_titles: groups},
	    });
	}
    }
}

var self = module.exports = {
    asfinit: function (app) {
        app.use(function (req, res, next) {
            if (req.session.user && req.session.user.username) {
                req.user = req.session.user
            }
            res.locals.docs = app.locals.docs;
            next();
        });
    },

    asfroutes: function (ensureAuthenticated, app) {
        app.get("/users/login", asflogin); // replaces existing
        app.get("/users/logout", asflogout); // replaces existing        
        app.get('/cve/new', ensureAuthenticated, cvenew); // replaces existing
        app.get('/cve5/new', ensureAuthenticated, cvenew); // replaces existing        
        app.use('/.well-known', express.static("/opt/cveprocess/.well-known", { dotfiles: 'allow' } ));
        let ac = require('../customRoutes/allocatecve');
        app.use('/allocatecve', ensureAuthenticated, ac.protected);
        let publishcve = require('../customRoutes/publishcve');        
        app.use('/publishcve', ensureAuthenticated, publishcve.protected);        
        let semail = require('../customRoutes/sendemails');
        app.use('/sendemails', ensureAuthenticated, semail.protected);
        app.get('/users/token', ensureAuthenticated, token);
        app.get('/users/token/authorize', ensureAuthenticated, tokenauthorize.authorizeForm);
        app.post('/users/token/authorize', ensureAuthenticated, tokenauthorize.authorizeDecision);
        app.post('/users/token/exchange', tokenauthorize.exchange); // authenticated by code + PKCE verifier
        app.get('/users/setpmc', ensureAuthenticated, setpmc);
        app.get('/users/me/json', ensureAuthenticated, usersmejson);
        app.get('/users/list/json', ensureAuthenticated, userslistjson); // replaces existing
        app.get('/users/list/', ensureAuthenticated, userslist); // replaces existing
        app.get('/users/profile/:id', ensureAuthenticated, usersprofile); // replaces existing
        app.get('/asfemaillists', ensureAuthenticated, asfemaillists); // work around CORS
        app.get('/publicjson', asfpublicjsonlist);
        app.get('/publicjson/:id', asfpublicjson);
    },

    asfgroupacls: function (documentacl,yourpmcs) {
	//console.log('asf9 doc owner is '+documentacl+" and you are "+yourpmcs);
	if (yourpmcs.includes(conf.admingroupname)) {
	    return true;
	}
	for (let i=0; i< yourpmcs.length; i++) {
	    if (yourpmcs[i] == documentacl) {
		return true;
	    }
	}
	//console.log('asf9 access denied');
	return false;
    },

    // Sections whose records belong to a PMC (body.CNA_private.owner).
    asfownedsections: ['cve', 'cve5'],

    // Whether yourpmcs may see or change doc, a record of section.
    // A record without an owner is for the security team only.
    asfdocacl: function (section, doc, yourpmcs) {
        if (!self.asfownedsections.includes(section)) {
            return true;
        }
        const owner = doc && doc.body && doc.body.CNA_private && doc.body.CNA_private.owner;
        return self.asfgroupacls(owner || conf.admingroupname, yourpmcs);
    },

    // Mongo filter that limits a query on section to the records yourpmcs may see.
    asfownerquery: function (section, yourpmcs) {
        if (!self.asfownedsections.includes(section) || yourpmcs.includes(conf.admingroupname)) {
            return {};
        }
        return { 'body.CNA_private.owner': { '$in': yourpmcs } };
    },

    ownerCleared: function (oldBody, newBody) {
        const before = oldBody && oldBody.CNA_private && oldBody.CNA_private.owner;
        const after = newBody && newBody.CNA_private && newBody.CNA_private.owner;
        return Boolean(String(before || '').trim()) && !String(after || '').trim();
    },

    recordstate: function (body) {
        if (!body) {
            return undefined;
        }
        if (body.CNA_private && body.CNA_private.state) {
            return body.CNA_private.state;
        }
        if (body.CVE_data_meta && body.CVE_data_meta.STATE) {
            return body.CVE_data_meta.STATE;
        }
        return undefined;
    },

    readycontent: function (body) {
        if (!body) {
            return undefined;
        }
        if (body.containers && body.containers.cna) {
            const cna = JSON.parse(JSON.stringify(body.containers.cna));
            delete cna.references;
            return {
                state: body.CNA_private && body.CNA_private.state,
                cna: cna
            };
        }
        const cve4 = JSON.parse(JSON.stringify(body));
        delete cve4.references;
        delete cve4.CNA_private;
        return cve4;
    },

    asfreadyeditacl: function (oldBody, newBody, yourpmcs) {
        if (!oldBody || self.recordstate(oldBody) !== 'READY') {
            return true;
        }
        if (yourpmcs.includes(conf.admingroupname)) {
            return true;
        }
        return isDeepStrictEqual(self.readycontent(oldBody), self.readycontent(newBody));
    },

    // When a CVE record is changed this hook is called
    
    asfhookupsertdoc: function(req,dorefresh) {
        // in case we have an old record with no email list set CVE 5.0
        if (req.body.CNA_private) {
            if (!req.body.CNA_private.userslist || req.body.CNA_private.userslist == "") {
                //self.getemaillistforpmc(req.body.CNA_private.owner,function(res) {
                //    req.body.CNA_private.userslist = res;
                //    dorefresh = true;
                //    console.log(res);
                //});
            }
        }
	// enforce workflow state cve4
        if (req.body.CVE_data_meta) { // CVE 4.0
            if (req.body.CVE_data_meta.STATE == "RESERVED") {
	        // if it's in reserved but someone is editing it, move it to draft
	        if (!req.user.pmcs.includes(conf.admingroupname)) {
		    console.log("asf4 reserved but the description changed");
		    req.body.CVE_data_meta.STATE = "DRAFT";
		    dorefresh=true;
	        }
	    }
        }
        // enforce workflow state cve5
        if (req.body.CNA_private && req.body.CNA_private.state) { // CVE 5.0
            if (req.body.CNA_private.state == "RESERVED") {
	        // if it's in reserved but someone is editing it, move it to draft
	        if (!req.user.pmcs.includes(conf.admingroupname)) {
		    console.log("asf4 RESERVED but the description changed");
		    req.body.CNA_private.state = "DRAFT";
		    dorefresh=true;
	        } else {
		    console.log("asf4 RESERVED but saved by security, no change");
                }
	    }
        }        
    },

    asfhookshowcveacl: function(doc, req, res) {
        if (!doc) {
            if (req._parsedOriginalUrl.query == 'r') {
                res.render('blank', {
                    title: 'Error',
                });
                return false;
            }
            req.flash('error','');
            if (req.originalUrl.startsWith('/cve5/')) {
                res.redirect(req.originalUrl.replace("/cve5/","/cve/")+"?r");
            } else {
                res.redirect(req.originalUrl.replace("/cve/","/cve5/")+"?r");
            }
            return false;
        }
        if (doc && doc.body && doc.body.CNA_private && doc.body.CNA_private.owner) {
            if (!self.asfgroupacls(doc.body.CNA_private.owner, req.user.pmcs)) {
                req.flash('error','owned by pmc '+doc.body.CNA_private.owner);
                console.log("wrong acl");
                doc = {};
                res.render('blank', {
                    title: 'Error',
                });
                return false;
            }
        } else {
            req.flash('error','ACLs are bad tell security team "missing CNA_private.owner"');
            if (!self.asfgroupacls("security", req.user.pmcs)) {
                res.render('blank', {
                    title: 'Error',
                });

                return false;
            }
        }
        return true;
    },

    // Send an email when someone adds a comment to a CVE
    
    asfhookaddcomment: function(doc,req) {
        var pathcve = "cve5";
        if (doc.body.cveMetadata && doc.body.cveMetadata.cveId)
	var url = "https://"+req.get('host')+"/"+pathcve+"/"+req.body.id;
	se = email.sendemail({"from": "\""+req.user.name+"\" <"+req.user.email+">",
                              "to": self.getsecurityemailaddress(doc.body.CNA_private.owner),
                              "cc": "security@apache.org", 
                              "bcc": req.user.email,
			      "subject":"Comment added on "+req.body.id,
			      "text":req.body.plainText+"\n\n"+url}).then( (x) => {  console.log("sent notification mail "+x);});
    },

    asfhookaddhistory: function(oldDoc, newDoc) {
	if (oldDoc != null) {
            if (newDoc.body.CVE_data_meta) { // CVE 4.0
	        if (newDoc.body.CVE_data_meta.STATE != oldDoc.body.CVE_data_meta.STATE) {
		    console.log("asf4 changed state "+newDoc.body.CVE_data_meta.STATE);
		    if (["REVIEW","READY","PUBLIC"].includes(newDoc.body.CVE_data_meta.STATE) ||
                        (newDoc.body.CVE_data_meta.STATE == "DRAFT" && oldDoc.body.CVE_data_meta.SATE == "REVIEW" )) {
		        url = "https://cveprocess.apache.org/cve/"+newDoc.body.CVE_data_meta.ID;  // hacky
		        se = email.sendemail({"from": newDoc.author+"@apache.org",
					      "cc":newDoc.author+"@apache.org",
					      "subject":newDoc.body.CVE_data_meta.ID+" is now "+newDoc.body.CVE_data_meta.STATE,
					      "text":newDoc.author+" changed state from "+oldDoc.body.CVE_data_meta.STATE+" to "+newDoc.body.CVE_data_meta.STATE+"\n\n"+url}).then( (x) => {  console.log("sent notification mail "+x);});
		    }
	        }
	    }
            if (newDoc.body.CNA_private && newDoc.body.CNA_private.state) { // CVE 5.0
	        if (newDoc.body.CNA_private.state != oldDoc.body.CNA_private.state) {
		    console.log("asf4 changed state "+newDoc.body.CNA_private.state);
		    if (["REVIEW","READY","PUBLIC"].includes(newDoc.body.CNA_private.state) ||
                        (newDoc.body.CNA_private.state == "DRAFT" && oldDoc.body.CNA_private.state == "REVIEW" )) {
		        url = "https://cveprocess.apache.org/cve5/"+newDoc.body.cveMetadata.cveId;  // hacky
		        se = email.sendemail({"from": newDoc.author+"@apache.org",
                                              "to":"security@apache.org",
					      "cc":newDoc.author+"@apache.org",
					      "subject":newDoc.body.cveMetadata.cveId+" is now "+newDoc.body.CNA_private.state,
					      "text":newDoc.author+" changed state from "+oldDoc.body.CNA_private.state+" to "+newDoc.body.CNA_private.state+"\n\n"+url}).then( (x) => {  console.log("sent notification mail "+x);});
		    }
	        }
	    }            
        }
    },

    asfallowedtodelete: function(req) {
        return req.user.pmcs.includes(conf.admingroupname);
    },
    
    getsecurityemailaddress: function(pmc) {
        if (pmc == "security") {
            return "security@apache.org";
        }
        if (conf.pmcswithsecurityemails.includes(pmc)) {
            return "security@"+pmc+".apache.org";
        } else {
            return "private@"+pmc+".apache.org";        
        }
    },

    getemaillistforpmc: function(pmc, cb) {
        var pmcfull = pmc+".apache.org"
        var listname = "dev@"+pmcfull;
        try {
	    request('https://lists.apache.org/api/preferences.lua', {json:true},(err,cbres,body) => {
	        if (err) {console.log(err);}
	        else if (cbres.statusCode != 200) {console.log(cbres); }
                else {
                    if (body.lists && body.lists[pmcfull]) {
                        if (body.lists[pmcfull]["announce"]) {
                            listname = "announce@"+pmcfull;
                        } else if (body.lists[pmcfull]["announcements"]) {
                            listname = "announcements@"+pmcfull;
                        } else if (body.lists[pmcfull]["general"]) {
                            listname = "general@"+pmcfull;
                        } else if (body.lists[pmcfull]["users"]) {
                            listname = "users@"+pmcfull;
                        } else if (body.lists[pmcfull]["user"]) {
                            listname = "user@"+pmcfull;
                        } else if (body.lists[pmcfull]["discuss"]) {
                            listname = "discuss@"+pmcfull;
                        } else if (body.lists[pmcfull]["dev"]) {
                            listname = "dev@"+pmcfull;
                        }
                    }
                }
                cb(listname);
            });           
        } catch (error) {
            console.log(error);
            cb(listname);
        }    
    }
}

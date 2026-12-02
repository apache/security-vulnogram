const express = require('express');
// ASF
const asf =  require('../custom/asf.js');
// END ASF
const textUtil = require('../src/js/edit/util.js');
var jsonpatch = require('json-patch-extended');
var _ = require('lodash');
const docModel = require('../models/doc');
const querymw = require('../lib/querymw');

const {
    check,
    validationResult
} = require('express-validator');

const validator = require('validator');

module.exports = function (Document, opts) {
    var idRegex = new RegExp('^' + opts.idpattern + '$');
    function ensureRouteID(req, res, next) {
        if (idRegex.test(req.params.id)) {
            return next();
        }
        return next('route');
    }

    var checkID = check(opts.jsonidpath)
        .exists()
        .custom((val, {
            req
        }) => {
            if (validator.matches(val, '^' + opts.idpattern + '$')) {
                return true;
            }
            return false;
        })
        .withMessage('Document ID not valid. Expecting ' + opts.idpattern);

    var router = module.router = express.Router();

    // GET docuemnt
    router.get('/:id', ensureRouteID, [checkID], async function (req, res) {
        var q = {};
        q[opts.idpath] = req.params.id;
        try {
            var doc = await Document.findOne(q);
            var ucomments = undefined;
            if (!doc) {
                if (req.params.id != 'new') {
                    req.flash('error', 'ID not found: ' + req.params.id);
                }
            } else {
                ucomments = doc.comments;
            }
            // ASF
            if (!asf.asfhookshowcveacl(doc, req, res)) {
                module.router = router;
                return module;                                
            }
            // END ASF
            res.locals.renderStartTime = Date.now();
            if (opts.conf.readonly) {
                if (doc) {
                    delete doc._id;
                }
                res.setHeader("Content-Security-Policy", "default-src 'self'; connect-src 'none'; font-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'");
                res.render((opts.render == 'render' ? 'readonly' : opts.render), {
                    title: req.params.id,
                    doc: doc ? doc : {},
                    textUtil: textUtil,
                    doc_id: req.params.id,
                    csrfToken: req.csrfToken ? req.csrfToken() : '',
                    renderTemplate: 'default',
                    ucomments: ucomments
                });
            } else {
                res.render(opts.edit, {
                    title: req.params.id,
                    opts: opts,
                    doc_id: req.params.id,
                    idpath: opts.jsonidpath,
                    doc: doc,
                    textUtil: textUtil,
                    csrfToken: req.csrfToken ? req.csrfToken() : '',
                    allowAjax: true,
                    ucomments: ucomments
                });
            }
        } catch (err) {
            res.render('blank', {
                title: 'Error',
                message: 'failed. ' + err.message
            });
        }
    });

    if (opts.conf.readonly) {
        return module;
    }

    var existCheck = check(opts.jsonidpath)
        .exists()
        .custom((val, {
            req
        }) => {
            var q = {};
            q[opts.idpath] = val;
            return Document.findOne(q).then((doc) => {
                if (doc) {
                    throw new Error('Document ' + val + ' exists. Save with a different ID or Update the existing one');
                    return false;
                } else {
                    return true;
                }
            });
        });

    var queryMW = querymw(opts.facet);

    // Render a NEW editable document
    router.get('/new', queryMW, async function (req, res) {
        var doc = null;
        if (req.querymen.query[opts.idpath]) {
            var fq = {};
            fq[opts.idpath] = req.querymen.query[opts.idpath];
            var doc = await Document.findOne(fq);
        }
        if (doc) {
            res.redirect(req.querymen.query[opts.idpath]);
        } else {
            var doc = {};
            for (var a in req.querymen.query) {
                _.set(doc, a, req.querymen.query[a]);
            };
            //console.log(JSON.stringify(req.querymen.query));
            res.render(opts.edit, {
                title: 'New',
                doc: doc,
                opts: opts,
                idpath: opts.jsonidpath,
                textUtil: textUtil,
                csrfToken: req.csrfToken ? req.csrfToken() : '',
                allowAjax: true
            });
        }
    });


    module.addModelHistory = function (model, oldDoc, newDoc) {
        // ASF
        asf.asfhookaddhistory(oldDoc, newDoc);
        // END ASF
        if (oldDoc === null) {
            oldDoc = {
                __v: -1,
                _id: newDoc._id,
                author: newDoc.author,
                updatedAt: newDoc.updatedAt,
                body: {}
            }
        }
        var auditTrail = {
            parent_id: oldDoc._id,
            updatedAt: newDoc.updatedAt,
            author: newDoc.author,
            __v: oldDoc.__v + 1,
            body: {
                old_version: oldDoc.__v,
                old_author: oldDoc.author,
                old_date: oldDoc.updatedAt,
                patch: jsonpatch.compare(oldDoc.body, newDoc.body),
            },
        };
        //todo: replace bulkWrite callback with async insert for better error handling
        if (auditTrail.body.patch.length > 0) {
            model.bulkWrite([{
                insertOne: {
                    document: auditTrail
                }
            }], function (err) {
                if (err) {
                    console.log('Error: saving history ' + err);
                } else {
                }
            });
            return auditTrail;
        } else {
            return null;
        }
    }
    var historyCollectionName = opts.historyCollectionName
        || (opts.conf && opts.conf.historyCollectionName)
        || (opts.schemaName + '_histories');
    var History = docModel(historyCollectionName);
    var addHistory = function(oldDoc, newDoc) {
        return module.addModelHistory(History, oldDoc, newDoc);
    }

    // Creat a new document
    router.post(/\/(new)$/, [checkID, existCheck], async function (req, res) {
        let errors = validationResult(req).array();
        if (errors.length > 0) {
            var msg = 'Error: ';
            for (var e of errors) {
                msg += e.param + ': ' + e.msg + ' ';
            }
            res.json({
                type: 'err',
                msg: msg
            });
            return;
        }
        // ASF
        if (!asf.asfdocacl(opts.schemaName, { body: req.body }, req.user.pmcs)) {
            res.status(403);
            res.json({
                type: 'err',
                msg: 'Not saved. The record must belong to one of your PMCs.'
            });
            return;
        }
        // END ASF

        let now = new Date();
        let entry = {
            body: req.body,
            author: req.user.username,
            __v: 0,
            createdAt: now,
            updatedAt: now
        };
        try {
            var inserted = await Document.insertOne(entry);
            var doc = Object.assign({}, entry, { _id: inserted.insertedId });
            addHistory(null, doc);
            res.json({
                type: 'go',
                to: _.get(doc, opts.idpath)
            });
        } catch (err) {
            res.json({
                type: 'err',
                msg: 'Error ' + err
            });
        }
        return;
    });

    // Update or insert existing Document ID 
    router.post('/:id', ensureRouteID, [checkID], async function (req, res) {
        let errors = validationResult(req).array();
        if (errors.length > 0) {
            var msg = 'Error: ';
            for (var e of errors) {
                msg += e.param + ': ' + e.msg + ' ';
            }
            res.json({
                type: 'err',
                msg: msg
            });
            return;
        }

        //let doc = req.body;
        let inputID = _.get(req, opts.idpath);
        let queryNewID = {};
        let queryOldID = {};
        queryNewID[opts.idpath] = inputID;
        queryOldID[opts.idpath] = req.params.id;
        var renaming = (req.params.id != inputID);
        // ASF
        var dorefresh = false;
        // END ASF
        try {
            var existingDoc = await Document.findOne(queryNewID);
            if (existingDoc) {
                // check Document ID is being renamed.
                if (renaming) {
                    res.json({
                        type: 'err',
                        msg: 'Not saved. Document ' + inputID + ' exists. Save with a different ID or update the existing one.'
                    });
                    return;
                }
            }
            // ASF
            var oldDocACL = renaming ? await Document.findOne(queryOldID) : existingDoc;
            if (asf.ownerCleared(oldDocACL && oldDocACL.body, req.body)) {
                res.status(400);
                res.json({
                    type: 'err',
                    msg: 'Not saved. The record owner cannot be cleared.'
                });
                return;
            }
            // Both the record being replaced and the one being saved must
            // belong to one of the user's PMCs.
            if ((oldDocACL && !asf.asfdocacl(opts.schemaName, oldDocACL, req.user.pmcs))
                || !asf.asfdocacl(opts.schemaName, { body: req.body }, req.user.pmcs)) {
                res.status(403);
                res.json({
                    type: 'err',
                    msg: 'Not saved. The record must belong to one of your PMCs.'
                });
                return;
            }
            if (!asf.asfreadyeditacl(oldDocACL && oldDocACL.body, req.body, req.user.pmcs)) {
                res.status(403);
                res.json({
                    type: 'err',
                    msg: 'Not saved. This record is READY: only the security team can change it, apart from its references.'
                });
                return;
            }
            asf.asfhookupsertdoc(req,dorefresh);
            // END ASF
            var d = new Date();
            var newDoc = {
                body: req.body,
                author: req.user.username,
                updatedAt: d
            };
            var updateResult = await Document.findOneAndUpdate(
                queryOldID,
                {
                    "$set": newDoc,
                    "$inc": {
                        __v: 1
                    },
                    "$setOnInsert": {
                        createdAt: d
                    }
                }, {
                    upsert: true,
                    returnDocument: 'before'
		});
            var oldDoc = updateResult || null;
            if (oldDoc) {
                addHistory(oldDoc, newDoc);
            } else {
                var insertedDoc = await Document.findOne(queryNewID);
                addHistory(null, insertedDoc || newDoc);
            }
            // ASF
            if (renaming || dorefresh) {
            // END ASF
                res.json({
                    type: 'go',
                    to: inputID
                });
            } else {
                res.json({
                    type: 'saved'
                });
            }
        } catch (err) {
            res.json({
                type: 'err',
                msg: 'Error! Document not Updated, ' + err
            });
        }
        return;
    });

    //Delete Document
    router.delete('/:id', ensureRouteID, async function (req, res) {
        let query = {};
        query[opts.idpath] = req.params.id;

        // ASF
        console.log("ASF1 remove document",query);
        if (!asf.asfallowedtodelete(req)) {
            console.log("ASF1 no delete as "+req.user.pmcs + " is not in "+ opts.conf.admingroupname)
            res.send('not authorized');                                                   
            return;                                                                       
        }     
        // END ASF
        try {
            await Document.deleteOne(query);
            res.send('Deleted');
        } catch (err) {
            res.send('Error Deleting');
        }
    });

    // ASF
    // fetch either logs or comments
    var getSubDocs = async function (subSchema, doc_id, mypmcs) {
    // END ASF
        var q = {}
        q[opts.idpath] = doc_id;
        var parentDoc = await Document.findOne(q);
        if (parentDoc) {
            // ASF
            if (parentDoc.body && parentDoc.body.CNA_private && !asf.asfgroupacls(parentDoc.body.CNA_private.owner, mypmcs)) {
                return { 'message': 'Access Denied' };
            }
            // END ASF
            var subq = {
                parent_id: parentDoc._id
            }
            var ret = await subSchema.find(subq, {
                projection: {
                    _id: 0,
                    parent_id: 0
                }
            }).sort({
                updatedAt: -1
            }).toArray();
            return (ret);
        } else {
            return {
                'message': 'No parent document'
            };
        }
    }

    // Get document chage history (JSON patches)
    router.get('/log/:id', ensureRouteID, [checkID], function (req, res) {
        // ASF
        console.log(History, opts.schemaName);
        getSubDocs(History, req.params.id, req.user.pmcs).then(r => {
            res.json(r);
        });
        // END ASF
    });

    // Get document comments
    router.get('/comment/:id', ensureRouteID, [checkID], function (req, res) {
        // ASF
        getSubDocs(History, req.params.id, req.user.pmcs).then(r => {
            res.json(r);
        });
        // END ASF
    });

    return module;
}

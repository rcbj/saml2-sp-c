// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xmlsec_std.hpp"

#include <xmlsec/xmlsec.h>
#include <xmlsec/base64.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/list.h>
#include <xmlsec/membuf.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/openssl/app.h>
#include <xmlsec/openssl/crypto.h>
#include <xmlsec/openssl/evp.h>

#include <libxml/parser.h>
#include <libxml/valid.h>

#include <openssl/rand.h>

#include <memory>
#include <mutex>
#include <stdexcept>

namespace iya::saml::xmlsec_std {
namespace {

std::once_flag g_once;
std::string g_init_error;

// xmlsec1 reports every failure through this callback, which by default
// writes to stderr. A failure here is a verdict the caller turns into its own
// error (one message per failure), so nothing is printed.
void quiet(const char*, int, const char*, const char*, const char*, int, const char*) {}

void start() {
  xmlInitParser();
  if (xmlSecInit() < 0) {
    g_init_error = "xmlsec1 could not be initialised";
    return;
  }
  if (xmlSecCheckVersion() != 1) {
    g_init_error = "the xmlsec1 this process loaded is not the one it was built with";
    return;
  }
  if (xmlSecOpenSSLAppInit(nullptr) < 0 || xmlSecOpenSSLInit() < 0) {
    g_init_error = "xmlsec1's OpenSSL backend could not be initialised";
    return;
  }
  xmlSecErrorsSetCallback(quiet);
  // SignatureValue, DigestValue and CipherValue on one line, as before.
  xmlSecBase64SetDefaultLineSize(0);
}

struct KeyFree {
  void operator()(xmlSecKeyPtr key) const { xmlSecKeyDestroy(key); }
};
struct DsigFree {
  void operator()(xmlSecDSigCtxPtr ctx) const { xmlSecDSigCtxDestroy(ctx); }
};
struct EncFree {
  void operator()(xmlSecEncCtxPtr ctx) const { xmlSecEncCtxDestroy(ctx); }
};
struct ListFree {
  void operator()(xmlSecPtrListPtr list) const { xmlSecPtrListDestroy(list); }
};
struct MngrFree {
  void operator()(xmlSecKeysMngrPtr mngr) const { xmlSecKeysMngrDestroy(mngr); }
};
using Key = std::unique_ptr<xmlSecKey, KeyFree>;

// An xmlsec1 key holding a reference to pkey (the caller keeps its own).
Key key_of(EVP_PKEY* pkey) {
  if (!pkey || EVP_PKEY_up_ref(pkey) != 1) return nullptr;
  xmlSecKeyDataPtr data = xmlSecOpenSSLEvpKeyAdopt(pkey);
  if (!data) {
    EVP_PKEY_free(pkey);
    return nullptr;
  }
  Key key(xmlSecKeyCreate());
  if (!key || xmlSecKeySetValue(key.get(), data) < 0) {
    xmlSecKeyDataDestroy(data);
    return nullptr;
  }
  return key;
}

xmlSecTransformId transform_named(const std::string& uri) {
  return xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), BAD_CAST uri.c_str(), xmlSecTransformUsageAny);
}

// Adds each URI's transform to list; false when xmlsec1 has none of that name.
bool allow(xmlSecPtrListPtr list, const std::vector<std::string>& uris) {
  for (const auto& uri : uris) {
    xmlSecTransformId id = transform_named(uri);
    if (id == xmlSecTransformIdUnknown) return false;
    if (xmlSecTransformIdListFind(list, id) == 1) continue;
    if (xmlSecPtrListAdd(list, const_cast<void*>(static_cast<const void*>(id))) < 0) return false;
  }
  return true;
}

// The element's ID attribute, registered as an ID of its document so the
// same-document Reference resolves to it. Refused when the ID already names
// another attribute: the reference would then resolve somewhere else.
// Whether some element of the document other than `element` carries `id` as
// an ID, Id, AssertionID or xml:id attribute. A reference to an ID that two
// elements carry is refused whichever of them it would resolve to.
bool id_elsewhere(xmlNodePtr node, xmlNodePtr element, const std::string& id) {
  for (; node; node = node->next) {
    if (node->type != XML_ELEMENT_NODE) continue;
    if (node != element) {
      for (xmlAttrPtr a = node->properties; a; a = a->next) {
        std::string name = reinterpret_cast<const char*>(a->name);
        if (name != "ID" && name != "Id" && name != "AssertionID" && name != "id") continue;
        if (name == "id" && !(a->ns && a->ns->href && std::string(reinterpret_cast<const char*>(a->ns->href)) == "http://www.w3.org/XML/1998/namespace"))
          continue;
        xmlChar* value = xmlNodeListGetString(node->doc, a->children, 1);
        bool same = value && id == reinterpret_cast<const char*>(value);
        xmlFree(value);
        if (same) return true;
      }
    }
    if (id_elsewhere(node->children, element, id)) return true;
  }
  return false;
}

bool register_id(xmlNodePtr element, const std::string& id) {
  if (!element || !element->doc || id.empty()) return false;
  xmlAttrPtr attr = xmlHasProp(element, BAD_CAST "ID");
  if (!attr) return false;
  xmlChar* value = xmlNodeListGetString(element->doc, attr->children, 1);
  bool same = value && id == reinterpret_cast<const char*>(value);
  xmlFree(value);
  if (!same) return false;
  if (id_elsewhere(xmlDocGetRootElement(element->doc), element, id)) return false;
  xmlAttrPtr registered = xmlGetID(element->doc, BAD_CAST id.c_str());
  if (registered) return registered == attr;
  return xmlAddID(nullptr, element->doc, BAD_CAST id.c_str(), attr) != nullptr;
}

std::unique_ptr<xmlSecDSigCtx, DsigFree> dsig_ctx(const SignatureProfile& profile, xmlSecPtrListPtr reference_transforms) {
  std::unique_ptr<xmlSecDSigCtx, DsigFree> ctx(xmlSecDSigCtxCreate(nullptr));
  if (!ctx) return nullptr;
  ctx->enabledReferenceUris = xmlSecTransformUriTypeSameDocument;
  if (!allow(&ctx->transformCtx.enabledTransforms, {profile.canonicalization, profile.signature_method})) return nullptr;
  std::vector<std::string> in_reference = profile.transforms;
  in_reference.push_back(profile.digest_method);
  if (!allow(reference_transforms, in_reference)) return nullptr;
  ctx->enabledReferenceTransforms = reference_transforms;
  return ctx;
}

}  // namespace

void init() {
  std::call_once(g_once, start);
  if (!g_init_error.empty()) throw std::runtime_error(g_init_error);
}

bool verify(xmlNodePtr element, xmlNodePtr signature, EVP_PKEY* pkey, const SignatureProfile& profile, std::string* verified) {
  if (verified) verified->clear();
  init();
  if (!element || !signature || signature->parent != element || !register_id(element, profile.id)) return false;
  std::unique_ptr<xmlSecPtrList, ListFree> reference_transforms(xmlSecPtrListCreate(xmlSecTransformIdListId));
  if (!reference_transforms) return false;
  auto ctx = dsig_ctx(profile, reference_transforms.get());
  if (!ctx) return false;
  Key key = key_of(pkey);
  if (!key) return false;
  ctx->signKey = key.release();
  if (verified) ctx->flags |= XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES;
  int ret = xmlSecDSigCtxVerify(ctx.get(), signature);
  bool ok = ret == 0 && ctx->status == xmlSecDSigStatusSucceeded;
  // xmlsec1 leaves the wrapping defence to its caller. The caller checked the
  // one Reference before; this checks that the one xmlsec1 processed is it.
  if (ok) {
    ok = xmlSecPtrListGetSize(&ctx->signedInfoReferences) == 1;
    auto* ref = ok ? static_cast<xmlSecDSigReferenceCtxPtr>(xmlSecPtrListGetItem(&ctx->signedInfoReferences, 0)) : nullptr;
    ok = ref && ref->status == xmlSecDSigStatusSucceeded && ref->uri &&
         std::string(reinterpret_cast<const char*>(ref->uri)) == "#" + profile.id;
    if (ok && verified) {
      xmlSecBufferPtr octets = ref->preDigestMemBufMethod ? xmlSecTransformMemBufGetBuffer(ref->preDigestMemBufMethod) : nullptr;
      ok = octets != nullptr;
      if (ok) verified->assign(reinterpret_cast<const char*>(xmlSecBufferGetData(octets)), xmlSecBufferGetSize(octets));
    }
  }
  ctx->enabledReferenceTransforms = nullptr;
  return ok;
}

void sign(xmlNodePtr element, xmlNodePtr signature, EVP_PKEY* pkey, const SignatureProfile& profile) {
  init();
  if (!element || !signature || !register_id(element, profile.id)) throw std::runtime_error("the element to sign has no usable ID");
  std::unique_ptr<xmlSecPtrList, ListFree> reference_transforms(xmlSecPtrListCreate(xmlSecTransformIdListId));
  if (!reference_transforms) throw std::runtime_error("xmlsec1 could not sign");
  auto ctx = dsig_ctx(profile, reference_transforms.get());
  if (!ctx) throw std::runtime_error("xmlsec1 does not sign with " + profile.signature_method);
  Key key = key_of(pkey);
  if (!key) throw std::runtime_error("xmlsec1 cannot use this key");
  ctx->signKey = key.release();
  int ret = xmlSecDSigCtxSign(ctx.get(), signature);
  ctx->enabledReferenceTransforms = nullptr;
  if (ret < 0 || ctx->status != xmlSecDSigStatusSucceeded) throw std::runtime_error("xmlsec1 could not sign with " + profile.signature_method);
}

namespace {

// For ECDH-ES the recipient's key is this service provider's own private key,
// and the originator's is read from OriginatorKeyInfo (dsig11:ECKeyValue).
// A request for a private key (the recipient) is answered from the keys
// manager's store, which holds that one key, and never from the document.
xmlSecKeyPtr agreement_key(xmlNodePtr key_info, xmlSecKeyInfoCtxPtr ctx) {
  if ((ctx->keyReq.keyType & xmlSecKeyDataTypePrivate) != 0) return xmlSecKeysMngrFindKey(ctx->keysMngr, nullptr, ctx);
  return xmlSecKeysMngrGetKey(key_info, ctx);
}

}  // namespace

bool decrypt_key(xmlNodePtr encrypted_key, EVP_PKEY* pkey, const std::string& method_uri, std::string& cek) {
  init();
  cek.clear();
  if (!encrypted_key || !pkey) return false;
  bool agreement = method_uri == "http://www.w3.org/2001/04/xmlenc#kw-aes256";
  std::unique_ptr<xmlSecKeysMngr, MngrFree> mngr;
  if (agreement) {
    mngr.reset(xmlSecKeysMngrCreate());
    if (!mngr || xmlSecOpenSSLAppDefaultKeysMngrInit(mngr.get()) < 0) return false;
    Key own = key_of(pkey);
    if (!own || xmlSecOpenSSLAppDefaultKeysMngrAdoptKey(mngr.get(), own.get()) < 0) return false;
    own.release();
    mngr->getKey = agreement_key;
  }
  std::unique_ptr<xmlSecEncCtx, EncFree> ctx(xmlSecEncCtxCreate(mngr.get()));
  if (!ctx) return false;
  ctx->mode = xmlSecEncCtxModeEncryptedKey;
  if (!allow(&ctx->transformCtx.enabledTransforms, {method_uri})) return false;
  if (!agreement) {
    Key own = key_of(pkey);
    if (!own) return false;
    ctx->encKey = own.release();
  }
  xmlSecBufferPtr out = xmlSecEncCtxDecryptToBuffer(ctx.get(), encrypted_key);
  if (!out) return false;
  cek.assign(reinterpret_cast<const char*>(xmlSecBufferGetData(out)), xmlSecBufferGetSize(out));
  return true;
}

bool decrypt_content(xmlNodePtr encrypted_data, const std::string& cek, const std::string& cipher_uri, std::string& plain) {
  init();
  plain.clear();
  if (!encrypted_data || cek.empty()) return false;
  std::unique_ptr<xmlSecEncCtx, EncFree> ctx(xmlSecEncCtxCreate(nullptr));
  if (!ctx) return false;
  ctx->mode = xmlSecEncCtxModeEncryptedData;
  if (!allow(&ctx->transformCtx.enabledTransforms, {cipher_uri})) return false;
  ctx->encKey = xmlSecKeyReadMemory(xmlSecOpenSSLKeyDataAesId, reinterpret_cast<const xmlSecByte*>(cek.data()), cek.size());
  if (!ctx->encKey) return false;
  xmlSecBufferPtr out = xmlSecEncCtxDecryptToBuffer(ctx.get(), encrypted_data);
  if (!out) return false;
  plain.assign(reinterpret_cast<const char*>(xmlSecBufferGetData(out)), xmlSecBufferGetSize(out));
  return true;
}

}  // namespace iya::saml::xmlsec_std

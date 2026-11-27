#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <limits.h>
#include <string.h>

static EVP_MAC_CTX *ggm_context(void) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;
    EVP_MAC_free(mac);
    char digest[] = "SHA512";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end()
    };
    if (ctx && !EVP_MAC_CTX_set_params(ctx, params)) {
        EVP_MAC_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static int expand_seed(EVP_MAC_CTX *ctx, const unsigned char *seed, unsigned char *children) {
    size_t size = 0;
    return EVP_MAC_init(ctx, seed, 32, NULL) &&
           EVP_MAC_update(ctx, (const unsigned char *)"GGM-PRG-v1", 10) &&
           EVP_MAC_final(ctx, children, &size, 64) && size == 64;
}

/* Same GGM path for independent keys; no persistent context or key cache. */
static PyObject *evaluate(PyObject *args, int batch) {
    const char *keys;
    Py_ssize_t length;
    PyObject *index_arg;
    int depth;
    if (!PyArg_ParseTuple(args, "y#Oi", &keys, &length, &index_arg, &depth))
        return NULL;
    unsigned long long index = PyLong_AsUnsignedLongLong(index_arg);
    if (PyErr_Occurred())
        return NULL;
    if ((!batch && length != 32) || length % 32 || depth < 0 || depth > 64 ||
        (depth < 64 && index >> depth)) {
        PyErr_SetString(PyExc_ValueError, "invalid GGM seeds, index or depth");
        return NULL;
    }
    if (depth == 0 || length == 0)
        return PyBytes_FromStringAndSize(keys, length);
    PyObject *result = PyBytes_FromStringAndSize(NULL, length);
    if (!result)
        return result;
    unsigned char seed[32], expanded[64];
    EVP_MAC_CTX *ctx = ggm_context();
    int ok = 0;
    if (!ctx)
        goto done;
    for (Py_ssize_t offset = 0; offset < length; offset += 32) {
        memcpy(seed, keys + offset, sizeof(seed));
        for (unsigned int bit = depth; bit > 0; --bit) {
            if (!expand_seed(ctx, seed, expanded))
                goto done;
            memcpy(seed, expanded + 32 * ((index >> (bit - 1)) & 1), sizeof(seed));
        }
        memcpy(PyBytes_AS_STRING(result) + offset, seed, sizeof(seed));
    }
    ok = 1;
done:
    EVP_MAC_CTX_free(ctx);
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(expanded, sizeof(expanded));
    if (!ok) {
        OPENSSL_cleanse(PyBytes_AS_STRING(result), length);
        Py_CLEAR(result);
        PyErr_SetString(PyExc_RuntimeError, "OpenSSL GGM derivation failed");
    }
    return result;
}
static PyObject *leaf(PyObject *self, PyObject *args) {
    (void)self;
    return evaluate(args, 0);
}
static PyObject *leaves(PyObject *self, PyObject *args) {
    (void)self;
    return evaluate(args, 1);
}

/* Visit only branches intersecting the window; emit newest (right) leaves first. */
static int fill_window(EVP_MAC_CTX *ctx, const unsigned char *seed, int depth,
                       unsigned long long first, unsigned long long last, char **out) {
    if (depth == 0) {
        memcpy(*out, seed, 32);
        *out += 32;
        return 1;
    }
    unsigned long long half = 1ULL << (depth - 1);
    unsigned char children[64];
    int ok = expand_seed(ctx, seed, children);
    if (ok && last >= half)
        ok = fill_window(ctx, children + 32, depth - 1,
                         first < half ? 0 : first - half, last - half, out);
    if (ok && first < half)
        ok = fill_window(ctx, children, depth - 1,
                         first, last < half ? last : half - 1, out);
    OPENSSL_cleanse(children, sizeof(children));
    return ok;
}

static PyObject *leaf_window(PyObject *self, PyObject *args) {
    (void)self;
    const unsigned char *seed;
    Py_ssize_t length, count;
    PyObject *first_arg;
    int depth;
    if (!PyArg_ParseTuple(args, "y#iOn", &seed, &length, &depth, &first_arg, &count))
        return NULL;
    unsigned long long first = PyLong_AsUnsignedLongLong(first_arg);
    if (PyErr_Occurred())
        return NULL;
    if (length != 32 || depth < 0 || depth > 64 || count < 1 ||
        count > PY_SSIZE_T_MAX / 32 || first > ULLONG_MAX - (unsigned long long)(count - 1)) {
        PyErr_SetString(PyExc_ValueError, "invalid GGM leaf window");
        return NULL;
    }
    unsigned long long last = first + (unsigned long long)(count - 1);
    if (depth < 64 && last >> depth) {
        PyErr_SetString(PyExc_ValueError, "GGM leaf window outside subtree");
        return NULL;
    }
    if (depth == 0)
        return PyBytes_FromStringAndSize((const char *)seed, 32);
    PyObject *result = PyBytes_FromStringAndSize(NULL, count * 32);
    if (!result)
        return NULL;
    char *out = PyBytes_AS_STRING(result);
    EVP_MAC_CTX *ctx = ggm_context();
    int ok = ctx && fill_window(ctx, seed, depth, first, last, &out);
    EVP_MAC_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(PyBytes_AS_STRING(result), count * 32);
        Py_DECREF(result);
        PyErr_SetString(PyExc_RuntimeError, "OpenSSL GGM derivation failed");
        return NULL;
    }
    return result;
}

static int entry_range_fits(unsigned long long start, Py_ssize_t count) {
    return start <= 0xffffffffULL && (unsigned long long)count <= 0x100000000ULL - start;
}

/* Batch H1: SHA256(prefix || be32(start+i) || tag) for i in [0,count). */
static PyObject *h1_many(PyObject *self, PyObject *args) {
    (void)self;
    const char *prefix;
    Py_ssize_t prefix_len;
    PyObject *start_arg, *tag_arg;
    Py_ssize_t count;
    if (!PyArg_ParseTuple(args, "y#OnO", &prefix, &prefix_len, &start_arg, &count, &tag_arg))
        return NULL;
    unsigned long long start = PyLong_AsUnsignedLongLong(start_arg);
    if (PyErr_Occurred())
        return NULL;
    char *tag;
    Py_ssize_t tag_len;
    if (PyBytes_AsStringAndSize(tag_arg, &tag, &tag_len) < 0)
        return NULL;
    if (count < 0 || count > (1 << 28) || !entry_range_fits(start, count) ||
        prefix_len + 4 + tag_len > 4096) {
        PyErr_SetString(PyExc_ValueError, "invalid batch H1 arguments");
        return NULL;
    }
    PyObject *result = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)count * 32);
    if (!result)
        return NULL;
    unsigned char buffer[4096], digest[32];
    unsigned int digest_len = 0;
    memcpy(buffer, prefix, (size_t)prefix_len);
    memcpy(buffer + prefix_len + 4, tag, (size_t)tag_len);
    unsigned char *out = (unsigned char *)PyBytes_AS_STRING(result);
    for (Py_ssize_t i = 0; i < count; i++) {
        unsigned long long n = start + (unsigned long long)i;
        buffer[prefix_len] = (unsigned char)(n >> 24);
        buffer[prefix_len + 1] = (unsigned char)(n >> 16);
        buffer[prefix_len + 2] = (unsigned char)(n >> 8);
        buffer[prefix_len + 3] = (unsigned char)n;
        if (!EVP_Digest(buffer, (size_t)(prefix_len + 4 + tag_len), digest, &digest_len,
                        EVP_sha256(), NULL) || digest_len != 32) {
            Py_CLEAR(result);
            PyErr_SetString(PyExc_RuntimeError, "OpenSSL batch H1 failed");
            return NULL;
        }
        memcpy(out + i * 32, digest, 32);
    }
    return result;
}

/* Batch H2 XOR: item i XOR SHAKE256(prefix || be32(start+i) || tag, item_len). */
static PyObject *h2_xor_many(PyObject *self, PyObject *args) {
    (void)self;
    const char *prefix, *values;
    Py_ssize_t prefix_len, values_len;
    PyObject *start_arg, *tag_arg;
    int item_len;
    if (!PyArg_ParseTuple(args, "y#y#OiO", &prefix, &prefix_len, &values, &values_len,
                          &start_arg, &item_len, &tag_arg))
        return NULL;
    unsigned long long start = PyLong_AsUnsignedLongLong(start_arg);
    if (PyErr_Occurred())
        return NULL;
    char *tag;
    Py_ssize_t tag_len;
    if (PyBytes_AsStringAndSize(tag_arg, &tag, &tag_len) < 0)
        return NULL;
    if (item_len <= 0 || item_len > 256 || values_len % item_len ||
        !entry_range_fits(start, values_len / item_len) ||
        prefix_len + 4 + tag_len > 4096) {
        PyErr_SetString(PyExc_ValueError, "invalid batch H2 arguments");
        return NULL;
    }
    PyObject *result = PyBytes_FromStringAndSize(NULL, values_len);
    if (!result)
        return NULL;
    unsigned char buffer[4096], mask[256];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        Py_CLEAR(result);
        PyErr_SetString(PyExc_RuntimeError, "OpenSSL digest context failed");
        return NULL;
    }
    memcpy(buffer, prefix, (size_t)prefix_len);
    memcpy(buffer + prefix_len + 4, tag, (size_t)tag_len);
    unsigned char *out = (unsigned char *)PyBytes_AS_STRING(result);
    Py_ssize_t count = values_len / item_len;
    for (Py_ssize_t i = 0; i < count; i++) {
        unsigned long long n = start + (unsigned long long)i;
        buffer[prefix_len] = (unsigned char)(n >> 24);
        buffer[prefix_len + 1] = (unsigned char)(n >> 16);
        buffer[prefix_len + 2] = (unsigned char)(n >> 8);
        buffer[prefix_len + 3] = (unsigned char)n;
        if (!EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) ||
            !EVP_DigestUpdate(ctx, buffer, (size_t)(prefix_len + 4 + tag_len)) ||
            !EVP_DigestFinalXOF(ctx, mask, (size_t)item_len)) {
            EVP_MD_CTX_free(ctx);
            Py_CLEAR(result);
            PyErr_SetString(PyExc_RuntimeError, "OpenSSL batch H2 failed");
            return NULL;
        }
        for (int j = 0; j < item_len; j++)
            out[i * item_len + j] = (unsigned char)values[i * item_len + j] ^ mask[j];
    }
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(mask, sizeof(mask));
    return result;
}

/* SCEMM's existing H2(seed || be32(counter)) stream, 64 bytes per block. */
static PyObject *scemm_xor(PyObject *self, PyObject *args) {
    (void)self;
    const unsigned char *data, *seed, *domain;
    Py_ssize_t length, seed_len, domain_len;
    if (!PyArg_ParseTuple(args, "y#y#y#", &data, &length, &seed, &seed_len,
                          &domain, &domain_len)) return NULL;
    if (seed_len > 4096 || domain_len > 4096 ||
        (unsigned long long)((length + 63) / 64) > 0x100000000ULL) {
        PyErr_SetString(PyExc_ValueError, "invalid SCEMM stream length");
        return NULL;
    }
    PyObject *result = PyBytes_FromStringAndSize(NULL, length);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!result || !ctx) {
        Py_XDECREF(result); EVP_MD_CTX_free(ctx);
        PyErr_NoMemory(); return NULL;
    }
    unsigned char mask[64], counter[4];
    unsigned char *out = (unsigned char *)PyBytes_AS_STRING(result);
    for (Py_ssize_t offset = 0; offset < length; offset += 64) {
        unsigned int n = (unsigned int)(offset / 64);
        counter[0] = (unsigned char)(n >> 24); counter[1] = (unsigned char)(n >> 16);
        counter[2] = (unsigned char)(n >> 8); counter[3] = (unsigned char)n;
        if (!EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) ||
            !EVP_DigestUpdate(ctx, domain, (size_t)domain_len) ||
            !EVP_DigestUpdate(ctx, seed, (size_t)seed_len) ||
            !EVP_DigestUpdate(ctx, counter, sizeof(counter)) ||
            !EVP_DigestFinalXOF(ctx, mask, sizeof(mask))) {
            EVP_MD_CTX_free(ctx); OPENSSL_cleanse(mask, sizeof(mask)); Py_DECREF(result);
            PyErr_SetString(PyExc_RuntimeError, "OpenSSL SCEMM stream failed");
            return NULL;
        }
        Py_ssize_t size = length - offset < 64 ? length - offset : 64;
        for (Py_ssize_t i = 0; i < size; ++i) out[offset+i] = data[offset+i] ^ mask[i];
    }
    EVP_MD_CTX_free(ctx); OPENSSL_cleanse(mask, sizeof(mask));
    return result;
}

/* Single-table SUM(a*b), retaining Python integers and their exact precision. */
static PyObject *sum_product_rows(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *rows, *left, *right;
    if (!PyArg_ParseTuple(args, "OOO", &rows, &left, &right)) return NULL;
    PyObject *seq = PySequence_Fast(rows, "rows must be a sequence");
    if (!seq) return NULL;
    Py_ssize_t count = PySequence_Fast_GET_SIZE(seq);
    if (!count) { Py_DECREF(seq); Py_RETURN_NONE; }
    PyObject *total = PyLong_FromLong(0);
    for (Py_ssize_t i = 0; total && i < count; ++i) {
        PyObject *row = PySequence_Fast_GET_ITEM(seq, i);
        PyObject *a = PyObject_GetItem(row, left), *b = PyObject_GetItem(row, right);
        PyObject *product = a && b ? PyNumber_Multiply(a, b) : NULL;
        PyObject *next = product ? PyNumber_Add(total, product) : NULL;
        Py_XDECREF(a); Py_XDECREF(b); Py_XDECREF(product);
        Py_DECREF(total); total = next;
    }
    Py_DECREF(seq);
    return total;
}

static PyMethodDef methods[] = {
    {"leaf", leaf, METH_VARARGS, "Derive a GGM leaf from a 32-byte seed."},
    {"leaves", leaves, METH_VARARGS, "Derive the same leaf index for packed independent seeds."},
    {"leaf_window", leaf_window, METH_VARARGS, "Derive a descending window from one GGM subtree."},
    {"h1_many", h1_many, METH_VARARGS,
     "Batch H1: SHA256(prefix || be32(start+i) || tag) for consecutive i."},
    {"h2_xor_many", h2_xor_many, METH_VARARGS,
     "Batch H2 XOR: item i XOR SHAKE256(prefix || be32(start+i) || tag, item_len)."},
    {"scemm_xor", scemm_xor, METH_VARARGS, "SCEMM H2 stream XOR."},
    {"sum_product_rows", sum_product_rows, METH_VARARGS, "Exact SUM(a*b) over decrypted rows."},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, .m_name = "_ggm", .m_size = -1, .m_methods = methods
};
PyMODINIT_FUNC PyInit__ggm(void) { return PyModule_Create(&module); }

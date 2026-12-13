
/*
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_EXPR)
#include <ngx_http_expr_module.h>
#endif


#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_DEFAULT    0
#if 0
#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_301        301
#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_302        302
#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_303        303
#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_307        307
#define NGX_HTTP_INTERNAL_REDIRECT_FLAG_308        308
#endif


typedef enum {
    NGX_HTTP_INTERNAL_REDIRECT_PHASE_PREACCESS = 0,
    NGX_HTTP_INTERNAL_REDIRECT_PHASE_ACCESS,
    NGX_HTTP_INTERNAL_REDIRECT_PHASE_PRECONTENT,
    NGX_HTTP_INTERNAL_REDIRECT_PHASE_CONTENT,
    NGX_HTTP_INTERNAL_REDIRECT_PHASE_MAX
} ngx_http_internal_redirect_phase_e;


typedef struct {
    ngx_http_regex_t          *regex;
    ngx_http_complex_value_t  *replacement;
    ngx_uint_t                 flag;
    ngx_flag_t                 next;
#if (NGX_EXPR)
    ngx_expr_when_id_t         expr_id;
#else
    ngx_http_complex_value_t  *filter;
    ngx_uint_t                 negative;
#endif
} ngx_http_internal_redirect_rule_t;


typedef struct {
    ngx_array_t               *rules[NGX_HTTP_INTERNAL_REDIRECT_PHASE_MAX];
} ngx_http_internal_redirect_loc_conf_t;


static ngx_int_t ngx_http_internal_redirect_init(ngx_conf_t *cf);

static void *ngx_http_internal_redirect_create_conf(ngx_conf_t *cf);
static char *ngx_http_internal_redirect_merge_conf(ngx_conf_t *cf,
    void *parent, void *child);
static char *ngx_http_internal_redirect_rule(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);

static ngx_int_t ngx_http_internal_redirect_handler_preaccess(
    ngx_http_request_t *r);
static ngx_int_t ngx_http_internal_redirect_handler_access(
    ngx_http_request_t *r);
static ngx_int_t ngx_http_internal_redirect_handler_precontent(
    ngx_http_request_t *r);
static ngx_int_t ngx_http_internal_redirect_handler_content(
    ngx_http_request_t *r);

static ngx_command_t  ngx_http_internal_redirect_commands[] = {

    { ngx_string("internal_redirect"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                       |NGX_HTTP_SRV_WHEN_CONF|NGX_HTTP_LOC_WHEN_CONF
#endif
                       |NGX_CONF_1MORE,
      ngx_http_internal_redirect_rule,
      NGX_HTTP_LOC_CONF_OFFSET,
      0, NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_internal_redirect_module_ctx = {
    NULL,                                   /* preconfiguration */
    ngx_http_internal_redirect_init,        /* postconfiguration */

    NULL,                                   /* create main configuration */
    NULL,                                   /* init main configuration */
    NULL,                                   /* create server configuration */
    NULL,                                   /* merge server configuration */

    ngx_http_internal_redirect_create_conf, /* create location configuration */
    ngx_http_internal_redirect_merge_conf   /* merge location configuration */
};


ngx_module_t  ngx_http_internal_redirect_module = {
    NGX_MODULE_V1,
    &ngx_http_internal_redirect_module_ctx, /* module context */
    ngx_http_internal_redirect_commands,    /* module directives */
    NGX_HTTP_MODULE,                        /* module type */
    NULL,                                   /* init master */
    NULL,                                   /* init module */
    NULL,                                   /* init process */
    NULL,                                   /* init thread */
    NULL,                                   /* exit thread */
    NULL,                                   /* exit process */
    NULL,                                   /* exit master */
    NGX_MODULE_V1_PADDING
};


static void *
ngx_http_internal_redirect_create_conf(ngx_conf_t *cf)
{
    ngx_http_internal_redirect_loc_conf_t  *ilcf;

    ilcf = ngx_pcalloc(cf->pool,
        sizeof(ngx_http_internal_redirect_loc_conf_t));
    if (ilcf == NULL) {
        return NULL;
    }

    for (int i = 0; i < NGX_HTTP_INTERNAL_REDIRECT_PHASE_MAX; i++) {
        ilcf->rules[i] = NGX_CONF_UNSET_PTR;
    }

    return ilcf;
}


static char *
ngx_http_internal_redirect_merge_conf(ngx_conf_t *cf,
    void *parent, void *child)
{
    ngx_http_internal_redirect_loc_conf_t *prev = parent;
    ngx_http_internal_redirect_loc_conf_t *conf = child;
    ngx_http_internal_redirect_rule_t     *rule, *src;
    ngx_uint_t                             i, j;

    for (i = 0; i < NGX_HTTP_INTERNAL_REDIRECT_PHASE_MAX; i++) {
        if (conf->rules[i] == NGX_CONF_UNSET_PTR) {
            conf->rules[i] = prev->rules[i];

        } else if (prev->rules[i] != NGX_CONF_UNSET_PTR) {
            src = prev->rules[i]->elts;

            for (j = 0; j < prev->rules[i]->nelts; j++) {
                rule = ngx_array_push(conf->rules[i]);
                if (rule == NULL) {
                    return NGX_CONF_ERROR;
                }

                *rule = src[j];
            }
        }
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_internal_redirect_rule(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_internal_redirect_loc_conf_t *ilcf = conf;

    ngx_str_t                          *value;
    ngx_uint_t                          cur, last;
    ngx_http_internal_redirect_rule_t  *rule;
    ngx_regex_compile_t                 rc;
    u_char                              errstr[NGX_MAX_CONF_ERRSTR];
    ngx_str_t                           pattern, replacement;
#if !(NGX_EXPR)
    ngx_http_complex_value_t           *filter;
    ngx_flag_t                          negative;
#endif
    ngx_flag_t                          ignore_case, next;
    ngx_uint_t                          flag;
    ngx_int_t                           phase;
    ngx_http_compile_complex_value_t    ccv;
    ngx_str_t                           s;

    ignore_case = 0;
    next = 0;
#if !(NGX_EXPR)
    negative = 0;
    filter = NULL;
#endif
    phase = NGX_HTTP_INTERNAL_REDIRECT_PHASE_PRECONTENT;
    flag = NGX_HTTP_INTERNAL_REDIRECT_FLAG_DEFAULT;

    value = cf->args->elts;
    last = cf->args->nelts -1 ;

    if (cf->args->nelts < 3) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "invalid number of parameters in \"internal_redirect\"");
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&pattern, sizeof(pattern));
    ngx_memzero(&replacement, sizeof(replacement));

    cur = 1;

    for ( /* void */ ; cur <= last; cur++) {
        if (ngx_strcmp(value[cur].data, "-i") == 0) {
            ignore_case = 1;
            continue;
        }

        if (ngx_strcmp(value[cur].data, "-n") == 0) {
            next = 1;
            continue;
        }

        break;
    }

    if (cur + 1 > last) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid usage of \"internal_redirect\" directive");
        return NGX_CONF_ERROR;
    }

    pattern = value[cur];
    cur++;

    replacement = value[cur];
    cur++;

    for ( /* void */ ; cur <= last; cur++) {
        if (ngx_strncmp(value[cur].data, "phase=", 6) == 0) {
            s.data = value[cur].data + 6;
            s.len  = value[cur].len - 6;

            if (ngx_strcmp(s.data, "preaccess") == 0) {
                phase = NGX_HTTP_INTERNAL_REDIRECT_PHASE_PREACCESS;

            } else if (ngx_strcmp(s.data, "access") == 0) {
                phase = NGX_HTTP_INTERNAL_REDIRECT_PHASE_ACCESS;

            } else if (ngx_strcmp(s.data, "precontent") == 0) {
                phase = NGX_HTTP_INTERNAL_REDIRECT_PHASE_PRECONTENT;

            } else if (ngx_strcmp(s.data, "content") == 0) {
                phase = NGX_HTTP_INTERNAL_REDIRECT_PHASE_CONTENT;

            } else {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid phase \"%V\"", &s);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[cur].data, "flag=", 5) == 0) {
            if (next) {
                return "\"-n\" parameter is incompatible with \"flag=\"";
            }

            s.data = value[cur].data + 5;
            s.len = value[cur].len - 5;

            if (ngx_strcmp(s.data, "http_301") == 0
                || ngx_strcmp(s.data, "permanent") == 0)
            {
                flag = NGX_HTTP_MOVED_PERMANENTLY;

            } else if (ngx_strcmp(s.data, "http_302") == 0
                       || ngx_strcmp(s.data, "redirect") == 0)
            {
                flag = NGX_HTTP_MOVED_TEMPORARILY;

            } else if (ngx_strcmp(s.data, "http_303") == 0) {
                flag = NGX_HTTP_SEE_OTHER;

            } else if (ngx_strcmp(s.data, "http_307") == 0) {
                flag = NGX_HTTP_TEMPORARY_REDIRECT;

            } else if (ngx_strcmp(s.data, "http_308") == 0) {
                flag = NGX_HTTP_PERMANENT_REDIRECT;

            } else {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid flag \"%V\"", &s);
                return NGX_CONF_ERROR;
            }

            continue;
        }

#if !(NGX_EXPR)
        if (ngx_strncmp(value[cur].data, "if=", 3) == 0
            || ngx_strncmp(value[cur].data, "if!=", 4) == 0)
        {
            if (ngx_strncmp(value[cur].data, "if=", 3) == 0) {
                s.len = value[cur].len - 3;
                s.data = value[cur].data + 3;
                negative = 0;

            } else {
                s.len = value[cur].len - 4;
                s.data = value[cur].data + 4;
                negative = 1;
            }

            ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));

            ccv.cf = cf;
            ccv.value = &s;
            ccv.complex_value = ngx_palloc(cf->pool,
                                           sizeof(ngx_http_complex_value_t));
            if (ccv.complex_value == NULL) {
                return NGX_CONF_ERROR;
            }

            if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
                return NGX_CONF_ERROR;
            }

            filter = ccv.complex_value;
            continue;
        }
#endif

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[cur]);
        return NGX_CONF_ERROR;
    }

    if (ilcf->rules[phase] == NGX_CONF_UNSET_PTR) {
        ilcf->rules[phase] = ngx_array_create(cf->pool, 4,
            sizeof(ngx_http_internal_redirect_rule_t));
        if (ilcf->rules[phase] == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    rule = ngx_array_push(ilcf->rules[phase]);
    if (rule == NULL) {
        return NGX_CONF_ERROR;
    }

    rule->flag = flag;
    rule->next = next;
#if (NGX_EXPR)
    rule->expr_id = ngx_expr_get_associated_when_id(cf);
#else
    rule->filter = filter;
    rule->negative = negative;
#endif

    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));
    rc.pool = cf->pool;
    rc.pattern = pattern;
    rc.err.len = NGX_MAX_CONF_ERRSTR;
    rc.err.data = errstr;

    if (ignore_case == 1) {
        rc.options = NGX_REGEX_CASELESS;
    }

    rule->regex = ngx_http_regex_compile(cf, &rc);
    if (rule->regex == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "regex \"%V\" compile failed: %V",
                           &pattern, &rc.err);
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));

    ccv.cf = cf;
    ccv.value = &replacement;
    ccv.complex_value = ngx_palloc(cf->pool,
                                   sizeof(ngx_http_complex_value_t));
    if (ccv.complex_value == NULL) {
        return NGX_CONF_ERROR;
    }

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    rule->replacement = ccv.complex_value;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_internal_redirect_handler(ngx_http_request_t *r, ngx_array_t *rules,
    ngx_flag_t finalize)
{
    u_char                             *p;
    ngx_str_t                           uri, args;
#if !(NGX_EXPR)
    ngx_str_t                           filter;
#endif
    ngx_int_t                           rc;
    ngx_uint_t                          i, matched;
    ngx_http_internal_redirect_rule_t  *rule;

    if (rules == NULL || rules == NGX_CONF_UNSET_PTR || rules->nelts == 0) {
        return NGX_DECLINED;
    }

    rule = rules->elts;
    matched = 0;

    ngx_str_null(&uri);

    for (i = 0; i < rules->nelts; i++) {

#if (NGX_EXPR)
        if (ngx_http_expr_get_result(r, rule[i].expr_id) != NGX_EXPR_WHEN_HIT)
        {
            continue;
        }
#else
        /* if= or if!= condition */
        if (rule[i].filter) {
            ngx_str_null(&filter);

            if (ngx_http_complex_value(r, rule[i].filter, &filter) != NGX_OK) {
                return NGX_ERROR;
            }

            if (filter.len == 0
                || (filter.len == 1 && filter.data[0] == '0'))
            {
                if (!rule[i].negative) {
                    continue;
                }

            } else {
                if (rule[i].negative) {
                    continue;
                }
            }
        }
#endif

        if (uri.data == NULL) {
            if (r->args.len == 0) {
                uri = r->uri;

            } else {
                uri.len = r->uri.len + 1 + r->args.len;
                uri.data = ngx_pnalloc(r->pool, uri.len);
                if (uri.data == NULL) {
                    return NGX_ERROR;
                }

                p = ngx_cpymem(uri.data, r->uri.data, r->uri.len);
                *p++ = '?';
                ngx_memcpy(p, r->args.data, r->args.len);
            }
        }

        rc = ngx_http_regex_exec(r, rule[i].regex, &uri);
        if (rc == NGX_DECLINED) {
            continue;
        }

        if (rc == NGX_ERROR) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "internal_redirect: regex match failed");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_str_null(&uri);

        if (ngx_http_complex_value(r, rule[i].replacement, &uri) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "internal_redirect: regex match failed");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        matched = 1;

        if (rule[i].flag >= NGX_HTTP_MOVED_PERMANENTLY) {
            ngx_http_clear_location(r);

            r->headers_out.location = ngx_list_push(&r->headers_out.headers);
            if (r->headers_out.location == NULL) {
                ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                return NGX_OK;
            }

            r->headers_out.location->hash = 1;
            r->headers_out.location->next = NULL;
            ngx_str_set(&r->headers_out.location->key, "Location");

            r->headers_out.location->value = uri;

            return rule[i].flag;
        }

        if (!rule[i].next) {
            break;
        }
    }

    if (!matched) {
        return NGX_DECLINED;
    }

    if (uri.data[0] == '@') {
        (void) ngx_http_named_location(r, &uri);

    } else if (uri.data[0] == '/') {
        ngx_str_null(&args);
        ngx_http_split_args(r, &uri, &args);

        if (uri.len == r->uri.len
            && ngx_strcmp(uri.data, r->uri.data) == 0)
        {
            if (args.len > 0) {
                r->args = args;

            } else {
                ngx_str_null(&r->args);
            }

            r->valid_unparsed_uri = 0;
            return NGX_DECLINED;
        }

        (void) ngx_http_internal_redirect(r, &uri, &args);

    } else {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "invalid internal redirect URI: \"%V\"", &uri);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (finalize) {
        ngx_http_finalize_request(r, NGX_DONE);
    }

    return NGX_DONE;
}


static ngx_int_t
ngx_http_internal_redirect_handler_preaccess(ngx_http_request_t *r)
{
    ngx_http_internal_redirect_loc_conf_t  *ilcf;
    ilcf = ngx_http_get_module_loc_conf(r, ngx_http_internal_redirect_module);
    if (ilcf == NULL) {
        return NGX_DECLINED;
    }
    return ngx_http_internal_redirect_handler(r,
        ilcf->rules[NGX_HTTP_INTERNAL_REDIRECT_PHASE_PREACCESS], 1);
}


static ngx_int_t
ngx_http_internal_redirect_handler_access(ngx_http_request_t *r)
{
    ngx_http_internal_redirect_loc_conf_t  *ilcf;
    ilcf = ngx_http_get_module_loc_conf(r, ngx_http_internal_redirect_module);
    if (ilcf == NULL) {
        return NGX_DECLINED;
    }
    return ngx_http_internal_redirect_handler(r,
        ilcf->rules[NGX_HTTP_INTERNAL_REDIRECT_PHASE_ACCESS], 1);
}


static ngx_int_t
ngx_http_internal_redirect_handler_precontent(ngx_http_request_t *r)
{
    ngx_http_internal_redirect_loc_conf_t  *ilcf;
    ilcf = ngx_http_get_module_loc_conf(r, ngx_http_internal_redirect_module);
    if (ilcf == NULL) {
        return NGX_DECLINED;
    }
    return ngx_http_internal_redirect_handler(r,
        ilcf->rules[NGX_HTTP_INTERNAL_REDIRECT_PHASE_PRECONTENT], 1);
}


static ngx_int_t
ngx_http_internal_redirect_handler_content(ngx_http_request_t *r)
{
    ngx_http_internal_redirect_loc_conf_t  *ilcf;
    ilcf = ngx_http_get_module_loc_conf(r, ngx_http_internal_redirect_module);
    if (ilcf == NULL) {
        return NGX_DECLINED;
    }
    return ngx_http_internal_redirect_handler(r,
        ilcf->rules[NGX_HTTP_INTERNAL_REDIRECT_PHASE_CONTENT], 0);
}


static ngx_int_t
ngx_http_internal_redirect_init(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_handler_pt        *h;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    if (cmcf == NULL) {
        return NGX_ERROR;
    }

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_internal_redirect_handler_preaccess;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_internal_redirect_handler_access;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_internal_redirect_handler_precontent;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_CONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_internal_redirect_handler_content;

    return NGX_OK;
}

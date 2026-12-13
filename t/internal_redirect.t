#!/usr/bin/perl

# Tests for ngx_http_internal_redirect_module.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map access
	ngx_http_internal_redirect_module/)->plan(74);

my $expr = $t->has_module('ngx_expr_module');
my @phases = qw/preaccess access precontent content/;
my @redirects = (
	(map { ["http_$_", $_] } (301, 302, 303, 307, 308)),
	['redirect', 302], ['permanent', 301]
);
my $locations = '';

for my $phase (@phases) {
	for my $next ('', '-n') {
		my $name = $next ? 'continue' : 'stop';
		$locations .= <<EOF;
        location = /$phase-$name {
            internal_redirect $next ^/$phase-$name\$ /target?step=first
                phase=$phase;
            internal_redirect ^/target\\?step=first\$ /target?step=second
                phase=$phase;
        }
EOF
	}
}

for my $redirect (@redirects) {
	my $flag = $redirect->[0];
	$locations .= <<EOF;
        location = /external-$flag {
            internal_redirect ^/external-$flag\$ /target flag=$flag;
            internal_redirect ^/target\$ /fallback;
        }
EOF
}

my $conditional = $expr ? <<'EOF' : <<'EOF_LEGACY';
            when enabled {
                internal_redirect ^/conditional(?:\?.*)?$
                    /target?selected=condition;
            }
EOF
            internal_redirect ^/conditional(?:\?.*)?$
                /target?selected=condition if=$redirect_enabled;
EOF_LEGACY

my $conditional_next = $expr ? <<'EOF' : <<'EOF_LEGACY';
            when enabled {
                internal_redirect -n ^/conditional-next(?:\?.*)?$
                    /target?step=first;
            }
EOF
            internal_redirect -n ^/conditional-next(?:\?.*)?$
                /target?step=first if=$redirect_enabled;
EOF_LEGACY

my $config = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_go $redirect_enabled {
        default 0;
        yes     1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        %%EXPR%%

        internal_redirect ^/server-old$ /target;
        internal_redirect ^/target\?step=child$ /target?step=parent;
        internal_redirect ^/child-miss$ /target?step=parent;
        internal_redirect ^/phase-inherit$ /target phase=access;

        %%LOCATIONS%%

        location = /child-stop {
            internal_redirect ^/child-stop$ /target?step=child;
        }

        location = /child-continue {
            internal_redirect -n ^/child-continue$ /target?step=child;
        }

        location = /child-miss {
            internal_redirect ^/unmatched$ /fallback;
        }

        location = /phase-inherit {
            internal_redirect ^/unmatched$ /fallback phase=preaccess;
        }

        location = /default-phase {
            internal_redirect -n ^/default-phase$ /target?step=first;
            internal_redirect ^/target\?step=first$ /target?step=second
                phase=precontent;
        }

        location = /default-denied {
            deny all;
            internal_redirect ^/default-denied$ /target;
        }

        location = /preaccess-denied {
            deny all;
            internal_redirect ^/preaccess-denied$ /target phase=preaccess;
        }

        location = /options-in {
            internal_redirect -i -n ^/OPTIONS-IN$ /target?step=first;
            internal_redirect ^/target\?step=first$ /target?step=second;
        }

        location = /options-ni {
            internal_redirect -n -i ^/OPTIONS-NI$ /target?step=first;
            internal_redirect ^/target\?step=first$ /target?step=second;
        }

        location ~ ^/old/ {
            internal_redirect ^/old/(.*)$ /new/$1;
        }

        location = /with-args {
            internal_redirect ^/with-args\?.*$ /target?copied=$arg_x;
        }

        location = /query-chain {
            internal_redirect ^/miss$ /fallback;
            internal_redirect -n ^/query-chain\?q=(.*)$ /step?value=$1;
            internal_redirect ^/step\?value=(.*)$ /target?result=$1;
        }

        location = /case {
            internal_redirect -i ^/CASE$ /target;
        }

        location = /conditional {
            %%CONDITIONAL%%
            internal_redirect ^/conditional(?:\?.*)?$ /fallback;
        }

        location = /conditional-next {
            %%CONDITIONAL_NEXT%%
            internal_redirect ^/target\?step=first$ /target?step=second;
            internal_redirect ^/conditional-next(?:\?.*)?$ /fallback;
        }

        location = /chain-end {
            internal_redirect -n ^/chain-end$ /target?step=first;
            internal_redirect ^/unmatched$ /fallback;
        }

        location = /chain-capture {
            internal_redirect -n ^/chain-(capture)$ /intermediate/$1?x=one;
            internal_redirect ^/intermediate/(.*)\?x=(.*)$
                /target?first=$1&second=$2;
        }

        location = /access-phase {
            internal_redirect ^/access-phase$ /target phase=access;
        }

        location = /precontent-phase {
            internal_redirect ^/precontent-phase$ /target phase=precontent;
        }

        location = /content-phase {
            internal_redirect ^/content-phase$ /target phase=content;
        }

        location = /named {
            internal_redirect ^/named$ @named;
        }

        location = /named-chain {
            internal_redirect -n ^/named-chain$ @intermediate;
            internal_redirect ^@intermediate$ @named;
        }

        location = /external {
            internal_redirect ^/external$ /target flag=http_302;
        }

        location = /invalid {
            internal_redirect ^/invalid$ relative;
        }

        location = /server-old {
            alias %%TESTDIR%%/original;
        }

        location /new/ {
            return 200 "$uri|$args";
        }

        location = /target {
            return 200 "$uri|$args";
        }

        location = /fallback {
            return 200 fallback;
        }

        location @named {
            return 200 "named:$uri";
        }
    }
}

EOF

my $declaration = $expr ? 'expr enabled str_eq $arg_go yes;' : '';
$config =~ s/%%EXPR%%/$declaration/;
$config =~ s/%%LOCATIONS%%/$locations/;
$config =~ s/%%CONDITIONAL%%/$conditional/;
$config =~ s/%%CONDITIONAL_NEXT%%/$conditional_next/;
$t->write_file_expand('nginx.conf', $config);

$t->write_file('original', 'original');
$t->run();

###############################################################################

sub body_is {
	my ($uri, $body, $name) = @_;
	like(http_get($uri), qr/\x0d\x0a\x0d\x0a\Q$body\E$/, $name);
}

body_is('/old/item', '/new/item|', 'regex capture changes URI');
body_is('/with-args?x=one', '/target|copied=one',
	'replacement variables set new arguments');
body_is('/query-chain?q=one', '/target|result=one',
	'query survives a miss and is not appended to the rewritten URI');
body_is('/case', '/target|', 'case-insensitive pattern matches');
body_is('/conditional?go=yes', '/target|selected=condition',
	'matching condition wins before fallback');
body_is('/conditional?go=no', 'fallback',
	'condition miss uses unconditional fallback');
body_is('/access-phase', '/target|', 'access phase redirect');
body_is('/precontent-phase', '/target|', 'precontent phase redirect');
body_is('/content-phase', '/target|', 'content phase redirect');
body_is('/named', 'named:/named', 'named location redirect');
body_is('/server-old', '/target|', 'server rule is inherited by location');

my $port = port(8080);
my $response = http_get('/external');
like($response, qr/^HTTP\/1\.1 302 /, 'HTTP redirect flag sets status');
like($response, qr{^Location: (?:http://localhost:$port)?/target\x0d$}m,
	'HTTP redirect flag sets location');

like(http_get('/invalid'), qr/^HTTP\/1\.1 500 /,
	'invalid replacement is rejected at runtime');

for my $phase (@phases) {
	body_is("/$phase-stop", '/target|step=first',
		"$phase stops after first match by default");
	body_is("/$phase-continue", '/target|step=second',
		"$phase continues with -n");
}

body_is('/child-stop', '/target|step=child',
	'child match stops before parent rule');
body_is('/child-continue', '/target|step=parent',
	'child -n continues into parent rule');
body_is('/child-miss', '/target|step=parent',
	'child miss continues into parent rule');
body_is('/phase-inherit', '/target|',
	'local preaccess rules do not replace inherited access rules');
body_is('/default-phase', '/target|step=second',
	'default phase shares the explicit precontent rule chain');
like(http_get('/default-denied'), qr/^HTTP\/1\.1 403 /,
	'default phase runs after access checks');
body_is('/preaccess-denied', '/target|',
	'explicit preaccess still redirects before access checks');
body_is('/options-in', '/target|step=second', '-i before -n');
body_is('/options-ni', '/target|step=second', '-n before -i');
body_is('/conditional-next?go=yes', '/target|step=second',
	'conditional -n continues using rewritten URI');
body_is('/conditional-next?go=no', 'fallback',
	'conditional -n miss reaches fallback');
body_is('/chain-end', '/target|step=first',
	'last matching replacement is used when later rules miss');
body_is('/chain-capture', '/target|first=capture&second=one',
	'continued regex captures use rewritten URI and arguments');
body_is('/named-chain', 'named:/named-chain',
	'continued chain can select a named location');

for my $redirect (@redirects) {
	my ($flag, $code) = @$redirect;
	my $response = http_get("/external-$flag");
	like($response, qr/^HTTP\/1\.1 $code /,
		"flag=$flag returns HTTP $code immediately");
	like($response, qr{^Location: (?:http://localhost:$port)?/target\x0d$}m,
		"flag=$flag preserves first replacement");
}

$t->stop();

for my $case (
	['^/old$ /target flag=break', 'invalid flag "break"'],
	['-n ^/old$', 'invalid usage'],
	['^/old$ /target -n', 'invalid parameter "-n"'],
	(map {
		['-n ^/old$ /target flag=' . $_->[0],
		'"internal_redirect" directive "-n" parameter is incompatible with "flag="']
	} @redirects),
	['-i -n ^/OLD$ /target phase=access flag=redirect',
		'"internal_redirect" directive "-n" parameter is incompatible with "flag="'],
	['-n -i ^/OLD$ /target flag=permanent phase=content',
		'"internal_redirect" directive "-n" parameter is incompatible with "flag="']
) {
	my ($parameters, $error) = @$case;
	$t->write_file_expand('invalid.conf', <<EOF);
%%TEST_GLOBALS%%
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    server {
        internal_redirect $parameters;
    }
}
EOF

	my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
	my $testdir = $t->testdir();
	my $output = `"$nginx" -p "$testdir/" -c invalid.conf -t 2>&1`;
	isnt($?, 0, "reject invalid parameters: $parameters");
	like($output, qr/\Q$error\E/, "configuration error: $error");
}

###############################################################################

# Fixed-policy selector. This processes data only; it never evaluates rule text.
function fail(message) { print message > "/dev/stderr"; bad=1; exit 2 }
function trim(value) { sub(/^[ \t\r]+/, "", value); sub(/[ \t\r]+$/, "", value); return value }
function option(token,    colon,key,value) {
    # Ignore option values unless the key affects rule identity or policy.
    # Quoting and escaping are checked for every option by the caller.
    if (token !~ /^[ \t\r]*(sid|rev|gid|flowbits|flowint|xbits|flowvar|pktvar|dataset|datarep|lua|luajit|bypass|filestore|requires|replace|noalert)[ \t\r]*(:|$)/) return
    colon=index(token, ":")
    key=trim(colon ? substr(token,1,colon-1) : token)
    if (key != "sid" && key != "rev" && key != "gid") {
        unsupported=1
        return
    }
    value=trim(colon ? substr(token,colon+1) : "")
    if (++seen_option[key] != 1 || value !~ /^[0-9]+$/ || length(value)>10) fail("invalid_rule_identity")
    identity[key]=value
}
BEGIN { FS="\t" }
FNR==NR {
    if (NF!=5 || $1 !~ /^[0-9]+$/ || length($1)>7 || $1<2000000 || $1>2799999 || ($1>=2100000 && $1<=2103999)) fail("invalid_selection")
    if ($2 !~ /^emerging-[a-z0-9_]+$/ || $2 ~ /^(emerging-deleted|emerging-retired)$/ || wanted[$1]++) fail("invalid_selection")
    if ($3=="drop") {
        if ($4 !~ /^[0-9]+$/ || length($4)>10 || length($5)!=64 || $5 !~ /^[a-f0-9]+$/) fail("invalid_drop_pin")
        if (++drops>1024) fail("invalid_policy_count")
    } else if ($3!="alert" || $4!="-" || $5!="-") fail("invalid_action")
    if (++total>9800) fail("invalid_policy_count")
    if (assemble) {
        # Load one bounded 128-rule block. Source category order may differ from
        # policy order; explicit ordinal records preserve the latter exactly.
        block=int((total-1)/128)
        if ((total-1)%128==0) {
            for (number in buffered) fail("unexpected_selected_rule")
            filename=outdir "/" block ".rules"; loaded=0
            while ((result=(getline record < filename))>0) {
                separator=index(record,"\t"); number=substr(record,1,separator-1)
                if (!separator || number !~ /^[1-9][0-9]*$/ || length(number)>4) fail("invalid_selected_block")
                number+=0
                if (number<block*128+1 || number>(block+1)*128 || number>expected_total ||
                    (number in buffered) || ++loaded>128) fail("invalid_selected_block")
                value=substr(record,separator+1)
                if (value !~ /^alert / || length(value)>65536) fail("invalid_selected_block")
                buffered[number]=value
            }
            close(filename)
            if (result<0) fail("selected_rule_missing")
        }
        if (!(total in buffered)) fail("selected_rule_missing")
        line=buffered[total]; delete buffered[total]
        selected_bytes+=length(line)+1
        if (selected_bytes>byte_limit) fail("selected_rules_oversized")
        if ($3=="drop") sub(/^alert /,"drop ",line)
        print line
    } else {
        category_for[$1]=$2; action_for[$1]=$3; revision_for[$1]=$4
        ordinal[$1]=total; pin_for[$1]=$5
    }
    next
}
{
    line=trim($0)
    if (line=="" || line ~ /^#/) next
    if (length(line)>65536 || line !~ /^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)[ \t]/ || substr(line,length(line),1)!=")") fail("invalid_rule_record")
    # Cheap candidate filter keeps daily work proportional to the small policy.
    # The quote-aware parser below remains authoritative; every selected SID
    # must still appear exactly once, so an ambiguous prefilter fails closed.
    if (!match(line,/sid:[ \t]*[0-9]+[ \t]*;/)) next
    hint=substr(line,RSTART,RLENGTH); gsub(/[^0-9]/,"",hint)
    if (!(hint in wanted)) next
    opening=index(line,"("); if (!opening) fail("invalid_rule_record")
    for (key in seen_option) delete seen_option[key]
    for (key in identity) delete identity[key]
    unsupported=0; quoted=0; escaped=0
    body=substr(line,opening+1,length(line)-opening-1)
    # Semicolons partition the scan, not the options. Remove escaped pairs only
    # from a temporary span when counting quote transitions; an odd trailing
    # backslash escapes the following semicolon. Original option text is sliced
    # once at an actual delimiter, never rebuilt character by character.
    span_count=split(body,spans,";"); token_start=1; offset=1
    for (i=1;i<=span_count;i++) {
        span_state=spans[i]
        escaped=0
        if (index(span_state,"\\")) {
            gsub(/\\./,"",span_state)
            escaped=(substr(span_state,length(span_state),1)=="\\")
        }
        if (index(span_state,"\"")) quoted=(quoted+gsub(/"/,"",span_state))%2
        offset+=length(spans[i])
        if (i<span_count) {
            if (!quoted && !escaped) {
                option(substr(body,token_start,offset-token_start))
                token_start=offset+1
            }
            escaped=0; offset++
        }
    }
    if (quoted || escaped || trim(substr(body,token_start))!="") fail("invalid_rule_options")
    sid=identity["sid"]
    if (!sid || !identity["rev"] || (identity["gid"]!="" && identity["gid"]!="1")) fail("invalid_rule_identity")
    if (!(sid in wanted)) next
    if (category_for[sid]!=category || matched[sid]++ || line !~ /^alert / || unsupported) fail("unsafe_selected_rule")
    if (action_for[sid]=="drop" && identity["rev"]!=revision_for[sid]) fail("drop_revision_changed")
    selected_bytes+=length(line)+1
    if (selected_bytes>byte_limit) fail("selected_rules_oversized")
    # Stream compact ordinal blocks. Do not retain category-sized rule text or
    # create a separate page-rounded tmpfs file for every SID.
    filename=outdir "/" int((ordinal[sid]-1)/128) ".rules"
    if (block_file != "" && block_file != filename && close(block_file)!=0) fail("selection_write_failed")
    block_file=filename
    print ordinal[sid] "\t" line >> block_file
    if (action_for[sid]=="drop") {
        print pin_for[sid] "\t" line >> dropfile
        wrote_drop=1
    }
}
END {
    if (bad) exit 2
    # Keep only the current ordinal block and the drop list open.
    if ((block_file != "" && close(block_file)!=0) || (wrote_drop && close(dropfile)!=0)) {
        print "selection_write_failed" > "/dev/stderr"; exit 2
    }
    if (total<1 || total>9800 || drops>1024) { print "invalid_policy_count" > "/dev/stderr"; exit 2 }
    if (validate_only) { print total, drops+0; exit }
    if (total!=expected_total || drops!=expected_drops || byte_limit<0 || byte_limit>8388608) { print "invalid_policy_count" > "/dev/stderr"; exit 2 }
    if (assemble) {
        for (number in buffered) { print "unexpected_selected_rule" > "/dev/stderr"; exit 2 }
        exit
    }
    for (sid in wanted) if (category_for[sid]==category && matched[sid]!=1) { print "missing_selected_rule" > "/dev/stderr"; exit 2 }
    print selected_bytes+0
}

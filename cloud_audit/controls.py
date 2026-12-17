"""Evaluate selected explicit Terraform resource attributes without reaching AWS."""
import json

UNKNOWN = object()

def attr(resource, *path):
    """Return UNKNOWN for missing values or Terraform-computed fields."""
    value=resource.get("change",{}).get("after")
    unknown=resource.get("change",{}).get("after_unknown",{})
    for key in path:
        if unknown is True or value is None:
            return UNKNOWN
        if isinstance(key,int):
            if not isinstance(value,list) or len(value)<=key:return UNKNOWN
            value=value[key]
            unknown=unknown[key] if isinstance(unknown,list) and len(unknown)>key else {}
        else:
            if not isinstance(value,dict) or key not in value:return UNKNOWN
            value=value[key]
            unknown=unknown.get(key,{}) if isinstance(unknown,dict) else {}
    if unknown is True or value is None:return UNKNOWN
    return value

def eq(resource,path,value):
    actual=attr(resource,*path)
    return UNKNOWN if actual is UNKNOWN else actual==value

def one_of(resource,path,choices):
    actual=attr(resource,*path)
    return UNKNOWN if actual is UNKNOWN else actual in choices

def retention(resource):
    value=attr(resource,"retention_in_days")
    return UNKNOWN if value is UNKNOWN else isinstance(value,int) and value>=30

def ingress(resource):
    rules=attr(resource,"ingress")
    if rules is UNKNOWN:return UNKNOWN
    for rule in rules:
        if not isinstance(rule,dict):return UNKNOWN
        if not all(k in rule for k in ("cidr_blocks","ipv6_cidr_blocks")):return UNKNOWN
        if "0.0.0.0/0" in rule["cidr_blocks"] or "::/0" in rule["ipv6_cidr_blocks"]:return False
    return True

def iam(resource,field):
    policy=attr(resource,"policy")
    if policy is UNKNOWN:return UNKNOWN
    try: document=json.loads(policy) if isinstance(policy,str) else policy
    except (ValueError,TypeError): return UNKNOWN
    statements=document.get("Statement",[]) if isinstance(document,dict) else []
    if not statements:return UNKNOWN
    if isinstance(statements,dict):statements=[statements]
    for statement in statements:
        if not isinstance(statement,dict):return UNKNOWN
        if statement.get("Effect")!="Allow":continue
        if "NotAction" in statement or "NotResource" in statement:return False
        values=statement.get(field)
        if values is None:return UNKNOWN
        if isinstance(values,str):values=[values]
        if not isinstance(values,list):return UNKNOWN
        if any(isinstance(v,str) and (v=="*" or (field=="Action" and "*" in v)) for v in values):return False
    return True

# ID, AWS resource type, security objective, severity, predicate, recommendation.
CONTROLS=[
 ("AWS-01","aws_s3_bucket_public_access_block","Block public ACLs","high",lambda r:eq(r,("block_public_acls",),True),"Enable block_public_acls."),
 ("AWS-02","aws_s3_bucket_public_access_block","Block public bucket policies","high",lambda r:eq(r,("block_public_policy",),True),"Enable block_public_policy."),
 ("AWS-03","aws_s3_bucket_public_access_block","Ignore public ACLs","high",lambda r:eq(r,("ignore_public_acls",),True),"Enable ignore_public_acls."),
 ("AWS-04","aws_s3_bucket_public_access_block","Restrict public buckets","high",lambda r:eq(r,("restrict_public_buckets",),True),"Enable restrict_public_buckets."),
 ("AWS-05","aws_s3_bucket_versioning","Versioning explicitly enabled","medium",lambda r:eq(r,("versioning_configuration",0,"status"),"Enabled"),"Enable bucket versioning."),
 ("AWS-06","aws_s3_bucket_server_side_encryption_configuration","Encryption algorithm configured","high",lambda r:one_of(r,("rule",0,"apply_server_side_encryption_by_default",0,"sse_algorithm"),("AES256","aws:kms","aws:kms:dsse")),"Configure supported encryption."),
 ("AWS-07","aws_s3_bucket_ownership_controls","Bucket owner enforced","medium",lambda r:eq(r,("rule",0,"object_ownership"),"BucketOwnerEnforced"),"Enforce bucket ownership."),
 ("AWS-08","aws_security_group","No unrestricted IPv4/IPv6 inbound CIDR","high",ingress,"Remove world-open ingress; evaluate actual requirements."),
 ("AWS-09","aws_cloudwatch_log_group","Retention at least 30 days","medium",retention,"Configure retention to match policy."),
 ("AWS-10","aws_iam_policy","No wildcard Allow actions","high",lambda r:iam(r,"Action"),"Scope actions to reviewed operations."),
 ("AWS-11","aws_iam_policy","No all-resource Allow statements","medium",lambda r:iam(r,"Resource"),"Scope resources when supported; review justified exceptions."),
 ("AWS-12","aws_cloudtrail","Trail logging enabled","high",lambda r:eq(r,("enable_logging",),True),"Enable trail logging."),
 ("AWS-13","aws_cloudtrail","Multi-region trail","medium",lambda r:eq(r,("is_multi_region_trail",),True),"Review multi-region coverage."),
 ("AWS-14","aws_cloudtrail","Log file validation enabled","medium",lambda r:eq(r,("enable_log_file_validation",),True),"Enable log file validation."),
 ("AWS-15","aws_cloudtrail","Global service events included","medium",lambda r:eq(r,("include_global_service_events",),True),"Include global service events if applicable."),
 ("AWS-16","aws_ebs_volume","Volume encryption enabled","high",lambda r:eq(r,("encrypted",),True),"Create encrypted volume; plan migration if needed."),
]

def evaluate(plan):
    if not isinstance(plan.get("resource_changes"),list):
        raise ValueError("expected Terraform plan resource_changes array")
    rows=[]
    for id_,type_,title,severity,check,fix in CONTROLS:
        resources=[r for r in plan["resource_changes"] if r.get("type")==type_ and
                   r.get("change",{}).get("actions")!=["delete"]]
        if not resources:
            rows.append(dict(control=id_,resource=type_,title=title,severity=severity,status="unknown",remediation=fix))
            continue
        for resource in resources:
            result=check(resource)
            rows.append(dict(control=id_,resource=resource.get("address",type_),title=title,severity=severity,
                            status="unknown" if result is UNKNOWN else "pass" if result else "fail",remediation=fix))
    return rows

def compare(before,after):
    old={(r["control"],r["resource"]):r for r in before}
    new={(r["control"],r["resource"]):r for r in after}
    return {
        "before":{s:sum(r["status"]==s for r in before) for s in ("pass","fail","unknown")},
        "after":{s:sum(r["status"]==s for r in after) for s in ("pass","fail","unknown")},
        "verified_improvements":sum(r["status"]=="fail" and new.get(k,{}).get("status")=="pass" for k,r in old.items()),
        "regressions":sum(r["status"]=="pass" and new.get(k,{}).get("status")=="fail" for k,r in old.items()),
    }

# AWS IAM Privilege Escalation Policy Scanner

This tool is a static analyzer designed to identify privilege escalation vectors within AWS IAM policies (JSON). It is accessible at: https://matthieusonzogni.com/AWS-IAM-privilege-escalation-policy-scanner/

## Overview

The scanner performs a path analysis on IAM documents to uncover misconfigurations that could allow a restricted user to gain administrative control. The detection logic is based on the research conducted by Rhino Security Labs.

## Technical Implementation

- **Static Analysis**: Audits JSON structures without requiring AWS credentials or API calls.
- **Path Detection**: Identifies 21 specific attack patterns where a combination of permissions (e.g., iam:PassRole + ec2:RunInstances) leads to full compromise.
- **Client-Side**: Analysis is performed locally in the browser to ensure data privacy.

## Detected Attack Vectors

| ID | Vector | Exploitation Logic | Remediation |
|:---|:---|:---|:---|
| 01 | CreatePolicyVersion | Creating a new admin version of an existing policy and setting it as default. | Use Permissions Boundaries to cap maximum privileges. |
| 02 | SetDefaultPolicyVersion | Rolling back to an older, insecure, or high-privilege policy version. | Delete unused policy versions and restrict the action. |
| 03 | EC2 PassRole | Launching an EC2 instance with an admin profile to steal credentials via IMDS. | Add iam:PassedToService conditions to Trust Policies. |
| 04 | CreateAccessKey | Generating new API keys for a highly privileged user to impersonate them. | Restrict resource to ${aws:username} variable. |
| 05 | CreateLoginProfile | Creating a console password for a user who does not have one yet. | Limit action to specific non-admin users. |
| 06 | UpdateLoginProfile | Resetting a target administrator's console password. | Enforce MFA and restrict profile update rights. |
| 07 | AttachUserPolicy | Directly attaching 'AdministratorAccess' to the current user account. | Use Service Control Policies (SCP) to deny policy modification. |
| 08 | AttachGroupPolicy | Adding administrative policies to an IAM group the attacker belongs to. | Limit group modification rights to security admins. |
| 09 | AttachRolePolicy | Attaching admin policies to an IAM role that the attacker can assume. | Monitor AttachRolePolicy actions and restrict target ARNs. |
| 10 | PutUserPolicy | Injecting a permissive inline policy directly into the attacker's user. | Disallow PutUserPolicy for non-administrative identities. |
| 11 | PutGroupPolicy | Injecting an administrative inline policy into a group. | Audit group inline policies and restrict PutGroupPolicy. |
| 12 | PutRolePolicy | Injecting an administrative inline policy into an assumable role. | Use Permissions Boundaries on roles and monitor CloudTrail. |
| 13 | AddUserToGroup | Adding oneself to an existing 'Admins' group. | Restrict Resource parameter to non-sensitive groups. |
| 14 | UpdateAssumeRolePolicy | Modifying a role's Trust Policy to allow self-assumption. | Lock down Trust Relationships for critical roles. |
| 15 | Lambda CreateFunction | Creating a Lambda with an admin role to execute malicious code. | Restrict PassRole with conditions on the Lambda service. |
| 16 | EventSourceMapping | Triggering an admin Lambda via DynamoDB/SQS triggers. | Monitor Event Source Mappings and limit PassRole usage. |
| 17 | UpdateFunctionCode | Modifying the code of an existing administrative Lambda function. | Implement Lambda Code Signing to prevent unauthorized code. |
| 18 | Glue CreateDevEndpoint | Creating a Glue endpoint with an admin role for SSH access to keys. | Restrict CreateDevEndpoint and audit Glue PassRole usage. |
| 19 | Glue UpdateDevEndpoint | Changing the SSH key of an existing administrative Glue endpoint. | Limit access to Glue configuration APIs. |
| 20 | CloudFormation Stack | Deploying an admin stack via CloudFormation with a privileged role. | Limit the roles that can be passed to CloudFormation. |
| 21 | DataPipeline Abuse | Using DataPipeline to execute administrative CLI commands. | Restrict access to DataPipeline and monitor definitions. |

## Credits

Research based on: [Rhino Security Labs - AWS IAM Privilege Escalation](https://rhinosecuritylabs.com/aws/aws-iam-privilege-escalation/)

## Author

Matthieu Sonzogni

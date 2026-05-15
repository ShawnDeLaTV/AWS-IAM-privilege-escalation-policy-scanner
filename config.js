const TRANSLATIONS = {
            fr: {
                app_title: "Analyseur de Politiques d'escalation de privilèges AWS",
                info_title: "Bon à savoir",
                info_desc: "Cet outil d'audit statique analyse vos politiques AWS IAM pour détecter l'intégralité des 21 méthodes d'escalade de privilèges identifiées par Rhino Security Labs.<br><br>L'objectif est d'identifier les combinaisons de permissions critiques permettant à un utilisateur restreint de devenir Administrateur.<br><br>Cette démarche est un pilier de la stratégie <b>Zero Trust</b>, garantissant que chaque entité possède strictement les droits nécessaires à sa fonction.",
                ref_link: "Recherche originale de Rhino Security Labs →",
                btn_analyze: "Lancer l'audit de sécurité",
                stat_title: "Analyse Terminée",
                stat_desc: "Vecteurs d'escalade détectés localement.",
                stat_label: "Vecteurs détectés",
                path_label: "Logique d'Exploitation",
                rec_label: "Stratégie de Remédiation"
            },
            en: {
                app_title: "AWS IAM Privilege Escalation Policy Scanner",
                info_title: "Good to know",
                info_desc: "This static audit tool analyzes your AWS IAM policies to detect all 21 privilege escalation methods identified by Rhino Security Labs.<br><br>The goal is to identify critical permission combinations that allow a restricted user to become an Administrator.<br><br>This process is a pillar of the <b>Zero Trust</b> strategy, ensuring each entity has strictly the rights necessary for its function.",
                ref_link: "View Rhino Security Labs research →",
                btn_analyze: "Run Security Audit",
                stat_title: "Analysis Complete",
                stat_desc: "Privilege escalation vectors detected locally.",
                stat_label: "Vectors detected",
                path_label: "Exploitation Logic",
                rec_label: "Remediation Strategy"
            }
        };

        const DEFAULT_POLICY = `{
  "PolicyName": "ExamplePolicy",
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:CreatePolicyVersion",
        "iam:PassRole",
        "ec2:RunInstances"
      ],
      "Resource": "*"
    }
  ]
}`;

        const RULES = [
            { id: "01", name: "iam:CreatePolicyVersion", actions: ["iam:CreatePolicyVersion"], 
                path: {fr: "L'attaquant possède le droit de modifier une politique qu'il possède déjà. Il crée une nouvelle version avec les droits 'AdministratorAccess' et utilise le paramètre --set-as-default pour l'activer immédiatement sans validation.", en: "Attacker has permission to modify a policy they already own. They create a new version with 'AdministratorAccess' and use the --set-as-default flag to activate it immediately."}, 
                rec: {fr: "Restreindre l'action aux seules politiques non-critiques via le paramètre Resource ou implémenter des <b>Permissions Boundaries</b> pour plafonner les privilèges maximums de l'utilisateur.", en: "Restrict the action to non-critical policies via the Resource parameter or implement <b>Permissions Boundaries</b> to cap the user's maximum privileges."} 
            },
            { id: "02", name: "iam:SetDefaultPolicyVersion", actions: ["iam:SetDefaultPolicyVersion"], 
                path: {fr: "L'attaquant bascule la politique actuelle vers une ancienne version (existante mais inactive) qui possédait des droits plus élevés ou une faille de sécurité.", en: "Attacker switches the current policy to an old version (existing but inactive) that had higher privileges or a security flaw."}, 
                rec: {fr: "Nettoyer systématiquement les anciennes versions de politiques (AWS en autorise 5). Limiter cette action aux administrateurs IAM de confiance.", en: "Systematically clean up old policy versions (AWS allows up to 5). Limit this action to trusted IAM administrators."} 
            },
            { id: "03", name: "ec2:RunInstances + iam:PassRole", actions: ["ec2:RunInstances", "iam:PassRole"], 
                path: {fr: "L'attaquant déploie une instance EC2 et lui 'passe' un rôle IAM d'administration (Instance Profile). Une fois l'instance lancée, il accède au Metadata Service (IMDS) pour voler les credentials temporaires du rôle admin.", en: "Attacker deploys an EC2 instance and 'passes' it an administrative IAM role (Instance Profile). Once launched, they access the Metadata Service (IMDS) to steal the role's temporary credentials."}, 
                rec: {fr: "Utiliser la condition <b>iam:PassedToService</b> pour s'assurer que le rôle ne peut être passé qu'à des services spécifiques et restreindre iam:PassRole aux seuls rôles nécessaires.", en: "Use the <b>iam:PassedToService</b> condition to ensure the role can only be passed to specific services and restrict iam:PassRole to only necessary roles."} 
            },
            { id: "04", name: "iam:CreateAccessKey", actions: ["iam:CreateAccessKey"], 
                path: {fr: "L'attaquant génère une nouvelle clé d'accès (Access Key) pour un autre utilisateur possédant des privilèges élevés, lui permettant d'agir en son nom via la CLI ou l'API.", en: "Attacker generates a new Access Key for another user with high privileges, allowing them to act on their behalf via the CLI or API."}, 
                rec: {fr: "Utiliser la condition <b>aws:username</b> pour permettre à un utilisateur de gérer uniquement ses propres clés, ou interdire la création de clés pour les comptes d'administration.", en: "Use the <b>aws:username</b> condition to allow users to manage only their own keys, or forbid key creation for administrative accounts."} 
            },
            { id: "05", name: "iam:CreateLoginProfile", actions: ["iam:CreateLoginProfile"], 
                path: {fr: "L'attaquant crée un mot de passe de console pour un utilisateur existant qui n'en possède pas encore, lui ouvrant un accès visuel complet au compte via l'interface Web.", en: "Attacker creates a console password for an existing user who doesn't have one yet, granting full visual access to the account via the Web interface."}, 
                rec: {fr: "Restreindre l'action via une politique de ressource limitant la création aux comptes de test ou utiliser des variables de politique pour restreindre l'action à l'utilisateur lui-même.", en: "Restrict the action via a resource policy limiting creation to test accounts or use policy variables to restrict the action to the user themselves."} 
            },
            { id: "06", name: "iam:UpdateLoginProfile", actions: ["iam:UpdateLoginProfile"], 
                path: {fr: "L'attaquant réinitialise le mot de passe de console d'un utilisateur cible pour en prendre le contrôle total.", en: "Attacker resets a target user's console password to gain full control over their account."}, 
                rec: {fr: "Mettre en place une authentification Multi-Facteurs (MFA) obligatoire et limiter le droit de mise à jour des profils de connexion aux seuls administrateurs de sécurité.", en: "Enforce Multi-Factor Authentication (MFA) and limit connection profile update rights to security administrators only."} 
            },
            { id: "07", name: "iam:AttachUserPolicy", actions: ["iam:AttachUserPolicy"], 
                path: {fr: "L'attaquant s'attache directement une politique d'administration (comme AdministratorAccess) à son propre compte utilisateur.", en: "Attacker directly attaches an administrative policy (like AdministratorAccess) to their own user account."}, 
                rec: {fr: "Interdire l'attachement de politiques puissantes via des <b>Service Control Policies (SCP)</b> au niveau de l'organisation ou auditer via CloudWatch Events.", en: "Forbid the attachment of powerful policies via <b>Service Control Policies (SCPs)</b> at the organizational level or audit via CloudWatch Events."} 
            },
            { id: "08", name: "iam:AttachGroupPolicy", actions: ["iam:AttachGroupPolicy"], 
                path: {fr: "L'attaquant attache une politique d'administration à un groupe dont il est membre, héritant ainsi de tous les droits du groupe.", en: "Attacker attaches an administrative policy to a group they are a member of, inheriting all the group's rights."}, 
                rec: {fr: "Limiter l'accès aux APIs de modification des groupes et appliquer le principe du moindre privilège sur les ressources de type 'Group'.", en: "Limit access to group modification APIs and apply the principle of least privilege to 'Group' resources."} 
            },
            { id: "09", name: "iam:AttachRolePolicy", actions: ["iam:AttachRolePolicy"], 
                path: {fr: "L'attaquant ajoute une politique d'administration à un rôle qu'il peut déjà assumer, augmentant ainsi indirectement ses propres droits.", en: "Attacker adds an administrative policy to a role they can already assume, indirectly increasing their own rights."}, 
                rec: {fr: "Surveiller étroitement les actions iam:AttachRolePolicy et restreindre les rôles cibles via les ARN dans la section Resource.", en: "Closely monitor iam:AttachRolePolicy actions and restrict target roles via ARNs in the Resource section."} 
            },
            { id: "10", name: "iam:PutUserPolicy", actions: ["iam:PutUserPolicy"], 
                path: {fr: "L'attaquant injecte une politique 'inline' hyper-permissive directement sur son utilisateur, contournant les politiques gérées classiques.", en: "Attacker injects an over-permissive 'inline' policy directly into their user, bypassing standard managed policies."}, 
                rec: {fr: "Préférer systématiquement les politiques gérées (Managed Policies) et restreindre drastiquement l'usage de PutUserPolicy.", en: "Always prefer Managed Policies and drastically restrict the use of PutUserPolicy."} 
            },
            { id: "11", name: "iam:PutGroupPolicy", actions: ["iam:PutGroupPolicy"], 
                path: {fr: "L'attaquant injecte une politique inline d'administration sur un groupe IAM auquel il appartient.", en: "Attacker injects an administrative inline policy into an IAM group they belong to."}, 
                rec: {fr: "Auditer les politiques inline des groupes et limiter le droit PutGroupPolicy aux administrateurs de la sécurité.", en: "Audit group inline policies and limit PutGroupPolicy rights to security administrators."} 
            },
            { id: "12", name: "iam:PutRolePolicy", actions: ["iam:PutRolePolicy"], 
                path: {fr: "L'attaquant injecte une politique inline d'administration sur un rôle qu'il est autorisé à assumer.", en: "Attacker injects an administrative inline policy into a role they are authorized to assume."}, 
                rec: {fr: "Utiliser des <b>Permissions Boundaries</b> sur les rôles et surveiller les modifications de politiques via CloudTrail.", en: "Use <b>Permissions Boundaries</b> on roles and monitor policy modifications via CloudTrail."} 
            },
            { id: "13", name: "iam:AddUserToGroup", actions: ["iam:AddUserToGroup"], 
                path: {fr: "L'attaquant s'ajoute lui-même à un groupe possédant déjà les droits d'administration (ex: groupe 'Admins').", en: "Attacker adds themselves to a group that already has administrative rights (e.g., 'Admins' group)."}, 
                rec: {fr: "Restreindre le paramètre Resource aux seuls groupes non-sensibles et auditer les changements d'appartenance aux groupes critiques.", en: "Restrict the Resource parameter to non-sensitive groups and audit membership changes to critical groups."} 
            },
            { id: "14", name: "iam:UpdateAssumeRolePolicy", actions: ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], 
                path: {fr: "L'attaquant modifie la 'Trust Policy' (politique de confiance) d'un rôle d'administration pour s'autoriser lui-même (ou un compte externe) à assumer ce rôle.", en: "Attacker modifies an administrative role's 'Trust Policy' to authorize themselves (or an external account) to assume that role."}, 
                rec: {fr: "Verrouiller les Trust Relationships des rôles critiques et ne permettre leur modification qu'à une minorité d'utilisateurs hautement privilégiés.", en: "Lock down critical role Trust Relationships and only allow their modification by a minority of highly privileged users."} 
            },
            { id: "15", name: "lambda:CreateFunction + iam:PassRole", actions: ["lambda:CreateFunction", "iam:PassRole", "lambda:InvokeFunction"], 
                path: {fr: "L'attaquant crée une fonction Lambda, lui passe un rôle d'administration, et y injecte du code malveillant (ex: exfiltrer des secrets). Il invoque ensuite la fonction pour exécuter l'attaque avec les droits du rôle admin.", en: "Attacker creates a Lambda function, passes it an administrative role, and injects malicious code. They then invoke the function to execute the attack with the admin role's privileges."}, 
                rec: {fr: "Restreindre iam:PassRole avec une condition sur le service Lambda et utiliser des <b>Permissions Boundaries</b> pour limiter ce que le rôle passé peut faire.", en: "Restrict iam:PassRole with a condition on the Lambda service and use <b>Permissions Boundaries</b> to limit what the passed role can do."} 
            },
            { id: "16", name: "lambda:CreateEventSourceMapping", actions: ["lambda:CreateFunction", "iam:PassRole", "lambda:CreateEventSourceMapping"], 
                path: {fr: "Similaire à la création de fonction, mais l'attaquant utilise un trigger (ex: DynamoDB ou SQS) pour déclencher automatiquement la Lambda admin s'il n'a pas le droit Invoke.", en: "Similar to function creation, but the attacker uses a trigger (e.g., DynamoDB or SQS) to automatically trigger the admin Lambda if they lack Invoke permissions."}, 
                rec: {fr: "Surveiller la création d'Event Source Mappings et limiter les droits PassRole aux seuls services nécessaires.", en: "Monitor the creation of Event Source Mappings and limit PassRole rights to only necessary services."} 
            },
            { id: "17", name: "lambda:UpdateFunctionCode", actions: ["lambda:UpdateFunctionCode"], 
                path: {fr: "L'attaquant modifie le code d'une fonction Lambda existante qui possède déjà un rôle d'administration pour y injecter son propre script d'attaque.", en: "Attacker modifies the code of an existing Lambda function that already has an administrative role to inject their own attack script."}, 
                rec: {fr: "Utiliser la signature de code (Code Signing) pour Lambda afin d'empêcher l'exécution de code non autorisé.", en: "Use Code Signing for Lambda to prevent the execution of unauthorized code."} 
            },
            { id: "18", name: "glue:CreateDevEndpoint + iam:PassRole", actions: ["glue:CreateDevEndpoint", "iam:PassRole"], 
                path: {fr: "L'attaquant crée un point de terminaison Glue et lui passe un rôle admin. Il accède ensuite aux credentials du rôle via un accès SSH au DevEndpoint.", en: "Attacker creates a Glue endpoint and passes it an admin role. They then access the role's credentials via SSH access to the DevEndpoint."}, 
                rec: {fr: "Restreindre glue:CreateDevEndpoint et auditer l'usage de PassRole pour les services Glue.", en: "Restrict glue:CreateDevEndpoint and audit PassRole usage for Glue services."} 
            },
            { id: "19", name: "glue:UpdateDevEndpoint", actions: ["glue:UpdateDevEndpoint"], 
                path: {fr: "L'attaquant modifie la clé publique SSH d'un DevEndpoint Glue existant possédant un rôle puissant pour s'y connecter et voler les credentials.", en: "Attacker modifies the SSH public key of an existing Glue DevEndpoint with a powerful role to connect and steal credentials."}, 
                rec: {fr: "Limiter l'accès aux APIs de configuration de Glue et surveiller les mises à jour de clés SSH.", en: "Limit access to Glue configuration APIs and monitor SSH key updates."} 
            },
            { id: "20", name: "cloudformation:CreateStack + iam:PassRole", actions: ["cloudformation:CreateStack", "iam:PassRole"], 
                path: {fr: "L'attaquant déploie un template CloudFormation qui crée de nouvelles ressources d'administration (utilisateurs, clés) en utilisant un rôle privilégié passé au service CloudFormation.", en: "Attacker deploys a CloudFormation template that creates new administrative resources (users, keys) using a privileged role passed to the CloudFormation service."}, 
                rec: {fr: "Vérifier les Trust Policies des rôles passés à CloudFormation et limiter PassRole aux seuls rôles de service approuvés.", en: "Check Trust Policies of roles passed to CloudFormation and limit PassRole to only approved service roles."} 
            },
            { id: "21", name: "datapipeline:PutPipelineDefinition", actions: ["datapipeline:CreatePipeline", "iam:PassRole", "datapipeline:PutPipelineDefinition"], 
                path: {fr: "L'attaquant crée un pipeline de données pour exécuter des commandes arbitraires avec un rôle d'administration.", en: "Attacker creates a data pipeline to execute arbitrary commands with an administrative role."}, 
                rec: {fr: "Restreindre l'accès à DataPipeline et surveiller les définitions de pipelines via CloudTrail.", en: "Restrict access to DataPipeline and monitor pipeline definitions via CloudTrail."} 
            }
        ];
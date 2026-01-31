# Month 2 Demo: Infrastructure as Code for Drift Detection
# This Terraform file represents the "desired state" that should match live infrastructure

# S3 Buckets - Should be private with logging enabled
resource "aws_s3_bucket" "bucket-1" {
  bucket = "bucket-1"
  
  # Security: Should be private
  acl = "private"
  
  # Compliance: Should have versioning enabled
  versioning {
    enabled = true
  }
  
  # Compliance: Should have logging enabled
  logging {
    target_bucket = aws_s3_bucket.log_bucket.id
    target_prefix = "log/"
  }
  
  # Security: Should block public access
  public_access_block {
    block_public_acls   = true
    block_public_policy   = true
    ignore_public_acls    = true
    restrict_public_buckets = true
  }
}

resource "aws_s3_bucket" "bucket-2" {
  bucket = "bucket-2"
  
  acl = "private"
  
  versioning {
    enabled = true
  }
  
  logging {
    target_bucket = aws_s3_bucket.log_bucket.id
    target_prefix = "log/"
  }
  
  public_access_block {
    block_public_acls   = true
    block_public_policy   = true
    ignore_public_acls    = true
    restrict_public_buckets = true
  }
}

# Log bucket for S3 logging
resource "aws_s3_bucket" "log_bucket" {
  bucket = "my-app-logs"
  acl = "private"
  
  versioning {
    enabled = true
  }
}

# EC2 Instances - Should be private with proper security groups
resource "aws_instance" "web_server" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  
  # Security: Should NOT have public IP
  associate_public_ip_address = false
  
  # Security: Should be in private subnets
  subnet_id = aws_subnet.private.id
  
  # Security: Should have proper security groups
  vpc_security_group_ids = [
    aws_security_group.web_sg.id,
    aws_security_group.database_sg.id
  ]
  
  # Security: Should have IAM role with least privilege
  iam_instance_profile = aws_iam_instance_profile.web_instance_profile.name
  
  tags = {
    Name = "web-server"
    Environment = "production"
  }
}

# Security Groups - Should be restrictive
resource "aws_security_group" "web_sg" {
  name        = "web-sg"
  description = "Security group for web servers"
  vpc_id      = aws_vpc.main.id
  
  # Only allow HTTPS from load balancer
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }
  
  # Only allow HTTP from load balancer
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }
  
  # Allow outbound to database
  egress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    security_groups = [aws_security_group.database_sg.id]
  }
  
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "database_sg" {
  name        = "database-sg"
  description = "Security group for database"
  vpc_id      = aws_vpc.main.id
  
  # Only allow connections from web servers
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    security_groups = [aws_security_group.web_sg.id]
  }
}

resource "aws_security_group" "alb_sg" {
  name        = "alb-sg"
  description = "Security group for Application Load Balancer"
  vpc_id      = aws_vpc.main.id
  
  # Allow HTTPS from internet
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  # Allow HTTP from internet (redirect to HTTPS)
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# IAM Roles - Should follow least privilege
resource "aws_iam_role" "web_instance_role" {
  name = "web-instance-role"
  
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "web_instance_policy" {
  role       = aws_iam_role.web_instance_role.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"  # Least privilege
}

resource "aws_iam_instance_profile" "web_instance_profile" {
  name = "web-instance-profile"
  role = aws_iam_role.web_instance_role.name
}

# VPC Configuration
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  
  tags = {
    Name = "main-vpc"
  }
}

# Private subnets only
resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-west-2a"
  map_public_ip_on_launch = false
  
  tags = {
    Name = "private-subnet"
  }
}

# Network ACLs for additional security
resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = [aws_subnet.private.id]
  
  # Allow HTTPS outbound
  egress {
    rule_no    = 100
    action     = "allow"
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_block = "0.0.0.0/0"
  }
  
  # Allow DNS outbound
  egress {
    rule_no    = 101
    action     = "allow"
    from_port = 53
    to_port   = 53
    protocol  = "udp"
    cidr_block = "0.0.0.0/0"
  }
  
  # Deny all other egress
  egress {
    rule_no    = 102
    action     = "deny"
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    cidr_block = "0.0.0.0/0"
  }
}

# CloudTrail for compliance
resource "aws_cloudtrail" "main" {
  name                          = "main-trail"
  s3_bucket_name               = aws_s3_bucket.log_bucket.id
  include_global_service_events = true
  is_multi_region_trail        = true
  
  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource_type {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.log_bucket.arn}/"]
    }
  }
}

# Config for compliance monitoring
resource "aws_config_configuration_recorder" "main" {
  name     = "main-config-recorder"
  role_arn = aws_iam_role.config_role.arn
  
  recording_group {
    all_supported = true
  }
}

resource "aws_iam_role" "config_role" {
  name = "config-role"
  
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "config.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "config_policy" {
  role       = aws_iam_role.config_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

# Security Hub for centralized security management
resource "aws_securityhub_account" "main" {
  depends_on = [aws_config_configuration_recorder.main]
}

# GuardDuty for threat detection
resource "aws_guardduty_detector" "main" {
  enable = true
}

# This Terraform file represents the "desired state" that should match the live AWS infrastructure.

"""
MONTH 2 DEMO: Infrastructure Drift Detection

SCENARIO: Manual changes in AWS Console create security drift

LIVE STATE (What actually exists in AWS):
- bucket-1: ACL = "public-read" (DRIFT! Should be private)
- EC2 instance: Public IP = "1.2.3.4" (DRIFT! Should be private)
- IAM role: Attached "AdministratorAccess" policy (DRIFT! Should be ReadOnly)

CODE STATE (What Terraform defines):
- bucket-1: ACL = "private" ✓
- EC2 instance: No public IP ✓
- IAM role: Attached "ReadOnlyAccess" policy ✓

INFRASTRUCTURE DRIFT DETECTION PROCESS:

1. AISec scans Terraform files to understand desired state
2. AISec queries live AWS infrastructure via APIs
3. AISec compares configurations and detects drift:
   - Security Misconfiguration: S3 bucket is public
   - Security Misconfiguration: EC2 instance has public IP
   - Compliance Violation: IAM role has excessive permissions

4. AISec generates auto-remediation:
   ```bash
   # Fix S3 bucket
   aws s3api put-bucket-acl --bucket bucket-1 --acl private
   
   # Fix EC2 instance
   aws ec2 modify-instance-attribute --instance-id i-1234567890abcdef0 --no-associate-public-ip-address
   
   # Fix IAM role
   aws iam detach-role-policy --role-name ExampleRole --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
   aws iam attach-role-policy --role-name ExampleRole --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
   ```

5. AISec creates PR with remediation code:
   - Updates Terraform to match live state (or vice versa)
   - Applies security best practices
   - Adds compliance checks

6. Auto-remediation for critical security issues:
   - S3 public buckets → Private immediately
   - Public EC2 instances → Remove public IP
   - Excessive IAM permissions → Least privilege

This prevents "configuration drift" where manual changes undermine security controls.
"""

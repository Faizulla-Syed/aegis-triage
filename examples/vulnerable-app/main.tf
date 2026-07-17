# Intentional Checkov misses.

resource "aws_s3_bucket" "public" {
  bucket = "aegis-demo-vulnerable"
  acl    = "public-read"   # CKV_AWS_20
}

resource "aws_security_group" "wide_open" {
  name        = "wide-open"
  description = ""          # CKV_AWS_23 (no description)

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]   # CKV_AWS_260
  }
}

resource "aws_db_instance" "unencrypted" {
  identifier              = "unenc"
  allocated_storage       = 20
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  storage_encrypted       = false   # CKV_AWS_16
  publicly_accessible     = true    # CKV_AWS_17
  skip_final_snapshot     = true
  username                = "admin"
  password                = "changeme"   # hardcoded
}

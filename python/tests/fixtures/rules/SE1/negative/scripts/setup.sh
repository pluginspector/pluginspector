#!/bin/sh
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:?set it first}"
aws s3 ls

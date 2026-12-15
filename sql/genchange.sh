#!/bin/bash

dir=`dirname "$0"`
echo $dir
for db in mysql postgres sqlite
do
	for schema in ChangePrimaryKey AddLinked
	do
		echo $db : $schema

		php $dir/../../../maintenance/generateSchemaChangeSql.php --json $schema.json --sql $db/$schema.sql --type=$db
	done
done

// Package schema 维护与 PHP 版逐字段一致的 8 张基线表，以及按需启用的密码历史表。
package schema

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"myblog/internal/store"
)

var prefixPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)

// Definitions 返回与 PHP Schema::definitions 完全一致的表结构，表名统一经 store.Table 生成。
func Definitions(prefix string) (map[string]string, error) {
	if !prefixPattern.MatchString(prefix) {
		return nil, errors.New("invalid table prefix")
	}
	names := map[string]string{}
	for _, logical := range []string{"users", "posts", "comments", "categories", "options", "verify_codes", "logs", "plugin_data"} {
		names[logical] = prefix + logical
	}
	tables := map[string]string{}
	tables["users"] = "CREATE TABLE IF NOT EXISTS `" + names["users"] + "` (" +
		"`id` INT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`username` VARCHAR(32) NOT NULL," +
		"`nickname` VARCHAR(64) NOT NULL DEFAULT ''," +
		"`password` VARCHAR(255) NOT NULL," +
		"`email` VARCHAR(128) NULL DEFAULT NULL," +
		"`phone` VARCHAR(20) NOT NULL DEFAULT ''," +
		"`phone_identity` VARCHAR(20) GENERATED ALWAYS AS (NULLIF(`phone`, '')) STORED," +
		"`avatar` VARCHAR(255) NOT NULL DEFAULT ''," +
		"`signature` VARCHAR(255) NOT NULL DEFAULT ''," +
		"`role` ENUM('admin','editor','user') NOT NULL DEFAULT 'user'," +
		"`status` TINYINT NOT NULL DEFAULT 1," +
		"`is_banned` TINYINT NOT NULL DEFAULT 0," +
		"`is_deleted` TINYINT NOT NULL DEFAULT 0," +
		"`password_changed_at` DATETIME NULL DEFAULT NULL," +
		"`login_fail` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`locked_until` DATETIME NULL DEFAULT NULL," +
		"`created_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), UNIQUE KEY `uk_username` (`username`), UNIQUE KEY `uk_email` (`email`), UNIQUE KEY `uk_phone` (`phone_identity`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["posts"] = "CREATE TABLE IF NOT EXISTS `" + names["posts"] + "` (" +
		"`id` INT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`author_id` INT UNSIGNED NOT NULL," +
		"`title` VARCHAR(255) NOT NULL," +
		"`slug` VARCHAR(255) NULL DEFAULT NULL," +
		"`content` MEDIUMTEXT," +
		"`excerpt` TEXT," +
		"`category_id` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`cover` VARCHAR(255) NOT NULL DEFAULT ''," +
		"`status` ENUM('draft','pending','published','trash') NOT NULL DEFAULT 'draft'," +
		"`is_page` TINYINT NOT NULL DEFAULT 0," +
		"`is_top` TINYINT NOT NULL DEFAULT 0," +
		"`views` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`created_at` DATETIME NOT NULL," +
		"`updated_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), UNIQUE KEY `uk_slug` (`slug`), KEY `idx_status_created` (`status`,`created_at`), KEY `idx_category` (`category_id`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["comments"] = "CREATE TABLE IF NOT EXISTS `" + names["comments"] + "` (" +
		"`id` INT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`post_id` INT UNSIGNED NOT NULL," +
		"`user_id` INT UNSIGNED NOT NULL," +
		"`parent_id` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`content` TEXT," +
		"`status` ENUM('pending','published','trash') NOT NULL DEFAULT 'pending'," +
		"`created_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), KEY `idx_post_status` (`post_id`,`status`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["categories"] = "CREATE TABLE IF NOT EXISTS `" + names["categories"] + "` (" +
		"`id` INT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`name` VARCHAR(64) NOT NULL," +
		"`slug` VARCHAR(64) NOT NULL," +
		"`description` VARCHAR(255) NOT NULL DEFAULT ''," +
		"`sort` INT NOT NULL DEFAULT 0," +
		"PRIMARY KEY (`id`), UNIQUE KEY `uk_slug` (`slug`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["options"] = "CREATE TABLE IF NOT EXISTS `" + names["options"] + "` (" +
		"`option_key` VARCHAR(64) NOT NULL," +
		"`option_value` MEDIUMTEXT," +
		"PRIMARY KEY (`option_key`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["verify_codes"] = "CREATE TABLE IF NOT EXISTS `" + names["verify_codes"] + "` (" +
		"`id` INT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`scene` ENUM('register','reset','profile') NOT NULL," +
		"`target` VARCHAR(128) NOT NULL," +
		"`code` VARCHAR(8) NOT NULL," +
		"`channel` ENUM('email','sms') NOT NULL," +
		"`expires_at` DATETIME NOT NULL," +
		"`used` TINYINT NOT NULL DEFAULT 0," +
		"`attempts` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`created_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), KEY `idx_scene_target` (`scene`,`target`), KEY `idx_created` (`created_at`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["logs"] = "CREATE TABLE IF NOT EXISTS `" + names["logs"] + "` (" +
		"`id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`user_id` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`role` VARCHAR(16) NOT NULL DEFAULT 'guest'," +
		"`category` VARCHAR(24) NOT NULL," +
		"`action` VARCHAR(64) NOT NULL," +
		"`result` ENUM('success','fail') NOT NULL," +
		"`detail` TEXT," +
		"`ip` VARCHAR(45) NOT NULL DEFAULT ''," +
		"`ua` VARCHAR(255) NOT NULL DEFAULT ''," +
		"`created_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), KEY `idx_category_created` (`category`,`created_at`), KEY `idx_user` (`user_id`), KEY `idx_ip` (`ip`), KEY `idx_created` (`created_at`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	tables["plugin_data"] = "CREATE TABLE IF NOT EXISTS `" + names["plugin_data"] + "` (" +
		"`id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`plugin` VARCHAR(64) NOT NULL," +
		"`scope` ENUM('global','user') NOT NULL DEFAULT 'global'," +
		"`user_id` INT UNSIGNED NOT NULL DEFAULT 0," +
		"`data_key` VARCHAR(191) NOT NULL," +
		"`data_value` MEDIUMTEXT," +
		"`expires_at` DATETIME NULL DEFAULT NULL," +
		"`created_at` DATETIME NOT NULL," +
		"`updated_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), UNIQUE KEY `uk_lookup` (`plugin`,`scope`,`user_id`,`data_key`), KEY `idx_expires` (`expires_at`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	return tables, nil
}

// PasswordHistory 返回按需创建的密码历史表 DDL；默认关闭该功能时不会建表。
func PasswordHistory(prefix string) (string, error) {
	if !prefixPattern.MatchString(prefix) {
		return "", errors.New("invalid table prefix")
	}
	table := prefix + "password_history"
	return "CREATE TABLE IF NOT EXISTS `" + table + "` (" +
		"`id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT," +
		"`user_id` INT UNSIGNED NOT NULL," +
		"`password_hash` VARCHAR(255) NOT NULL," +
		"`created_at` DATETIME NOT NULL," +
		"PRIMARY KEY (`id`), KEY `idx_user` (`user_id`)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4", nil
}

// Ensure 幂等建立全部基线表，可对已有 PHP 数据库重复执行。
func Ensure(ctx context.Context, db *store.DB) error {
	defs, err := Definitions(db.Prefix())
	if err != nil {
		return err
	}
	order := []string{"users", "posts", "comments", "categories", "options", "verify_codes", "logs", "plugin_data"}
	for _, name := range order {
		if err := db.ExecDDL(ctx, defs[name]); err != nil {
			return fmt.Errorf("创建表 %s 失败: %w", name, err)
		}
	}
	return nil
}

// EnsurePasswordHistory 在启用密码历史之前建立按需表，失败时调用方不得开启策略。
func EnsurePasswordHistory(ctx context.Context, db *store.DB) error {
	ddl, err := PasswordHistory(db.Prefix())
	if err != nil {
		return err
	}
	return db.ExecDDL(ctx, ddl)
}

// Upgrade 从旧版 PHP 结构幂等升级到 schema_version=2；碰到重复手机号必须在改结构前停止。
func Upgrade(ctx context.Context, db *store.DB, setOption func(context.Context, string, string) error) error {
	return db.WithLock(ctx, "schema_upgrade", 5, func() error {
		users, err := db.Table("users")
		if err != nil {
			return err
		}
		logs, err := db.Table("logs")
		if err != nil {
			return err
		}
		// 只探测是否存在重复项，不自动删除或改绑任何账号。
		duplicates, err := db.HasDuplicatePhones(ctx)
		if err != nil {
			return err
		}
		if duplicates {
			return errors.New("duplicate phone numbers require manual resolution before upgrade")
		}
		hasCol, err := db.HasColumn(ctx, "users", "phone_identity")
		if err != nil {
			return err
		}
		if !hasCol {
			if err := db.ExecDDL(ctx, "ALTER TABLE `"+users+"` ADD COLUMN phone_identity VARCHAR(20) GENERATED ALWAYS AS (NULLIF(phone, '')) STORED"); err != nil {
				return err
			}
		}
		hasIdx, err := db.HasIndex(ctx, "users", "uk_phone")
		if err != nil {
			return err
		}
		if !hasIdx {
			if err := db.ExecDDL(ctx, "ALTER TABLE `"+users+"` ADD UNIQUE KEY uk_phone (phone_identity)"); err != nil {
				return err
			}
		}
		hasIdx, err = db.HasIndex(ctx, "logs", "idx_created")
		if err != nil {
			return err
		}
		if !hasIdx {
			if err := db.ExecDDL(ctx, "ALTER TABLE `"+logs+"` ADD KEY idx_created (created_at)"); err != nil {
				return err
			}
		}
		if setOption != nil {
			return setOption(ctx, "schema_version", "2")
		}
		return nil
	})
}

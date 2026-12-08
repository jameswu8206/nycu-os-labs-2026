#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>

#define KFETCH_DEV_NAME "kfetch"
#define KFETCH_BUF_SIZE 1024

#define KFETCH_NUM_INFO 6

#define KFETCH_RELEASE   (1 << 0)
#define KFETCH_NUM_CPUS  (1 << 1)
#define KFETCH_CPU_MODEL (1 << 2)
#define KFETCH_MEM       (1 << 3)
#define KFETCH_UPTIME    (1 << 4)
#define KFETCH_NUM_PROCS (1 << 5)

#define KFETCH_FULL_INFO ((1 << KFETCH_NUM_INFO) - 1)


#define LOGO_LINES   7
#define LOGO_WIDTH   19                     
#define MAX_LINES    (2 + KFETCH_NUM_INFO)  
#define LINE_LEN     256

static const char *const kfetch_logo[LOGO_LINES] = {
	"        .-.        ",
	"       (.. |       ",
	"       <>  |       ",
	"      / --- \\      ",
	"     ( |   | )     ",
	"   |\\\\_)__(_//|   ",
	"  <__)------(__>   ",
};

/* ---- Module state ---- */
static dev_t kfetch_devt;
static struct cdev kfetch_cdev;
static struct class *kfetch_class;

static DEFINE_MUTEX(kfetch_lock);
static int kfetch_mask = KFETCH_FULL_INFO;

//count the processes that are running
static int count_processes(void)
{
	struct task_struct *p;
	int n = 0;

	rcu_read_lock();
	for_each_process(p)     /* one entry per thread group, like top */
		n++;
	rcu_read_unlock();
	return n;
}

/* what to do for each case in the switch statement */
static int kfetch_fmt_info(int bit, char *out, size_t sz)
{
	struct sysinfo si;

	switch (bit) {
	case KFETCH_RELEASE:
		return scnprintf(out, sz, "Kernel: %s", utsname()->release);
	case KFETCH_NUM_CPUS:
		return scnprintf(out, sz, "CPUs:   %u / %u",
				 num_online_cpus(), num_possible_cpus());
	case KFETCH_CPU_MODEL:
		return scnprintf(out, sz, "CPU:    %s", utsname()->machine);
	case KFETCH_MEM:
		si_meminfo(&si);
		return scnprintf(out, sz, "Mem:    %lu MB / %lu MB",
				 si.freeram >> (20 - PAGE_SHIFT),
				 si.totalram >> (20 - PAGE_SHIFT));
	case KFETCH_UPTIME:
		return scnprintf(out, sz, "Uptime: %llu mins",
				 ktime_get_boottime_seconds() / 60);
	case KFETCH_NUM_PROCS:
		return scnprintf(out, sz, "Procs:  %d", count_processes());
	}
	return 0;
}

/*compose the info line and the set bit arguments info*/
static int kfetch_build_info(int mask, char info[][LINE_LEN])
{
	const char *host = utsname()->nodename;
	int hlen = min_t(int, strlen(host), LINE_LEN - 1);
	int n = 0;

	strscpy(info[n++], host, LINE_LEN);
	memset(info[n], '-', hlen);
	info[n++][hlen] = '\0';

	for (int i = 0; i < KFETCH_NUM_INFO; i++) {
		int bit = 1 << i;            

		if ((mask & bit) && n < MAX_LINES)
			kfetch_fmt_info(bit, info[n++], LINE_LEN);
	}

	return n;
}

/* Merge logo (left) and info (right) */
static size_t kfetch_compose(int mask, char *buf, size_t sz)
{
	static char info[MAX_LINES][LINE_LEN];  /* protected by kfetch_lock */
	int ninfo = kfetch_build_info(mask, info);
	int rows = max(LOGO_LINES, ninfo);
	size_t len = 0;
	int i;

	for (i = 0; i < rows; i++)
		len += scnprintf(buf + len, sz - len, "%-*s%s\n", LOGO_WIDTH,
				 i < LOGO_LINES ? kfetch_logo[i] : "",
				 i < ninfo ? info[i] : "");
	return len;
}


//system call implementations for open, release, read, and write
static int kfetch_open(struct inode *inode, struct file *filp)
{

	filp->private_data = kzalloc(KFETCH_BUF_SIZE, GFP_KERNEL);
	return filp->private_data ? 0 : -ENOMEM;
}

static int kfetch_release(struct inode *inode, struct file *filp)
{
	kfree(filp->private_data);
	filp->private_data = NULL;
	return 0;
}

static ssize_t kfetch_read(struct file *filp, char __user *buffer,
			   size_t length, loff_t *offset)
{
	char *kbuf = filp->private_data;
	size_t len;

	if (*offset > 0)
		return 0;


	mutex_lock(&kfetch_lock);
	len = kfetch_compose(kfetch_mask, kbuf, KFETCH_BUF_SIZE);
	mutex_unlock(&kfetch_lock);

	len = min(len, length);
	if (copy_to_user(buffer, kbuf, len)) {
		pr_alert("kfetch: failed to copy data to user\n");
		return -EFAULT;
	}
	*offset += len;
	return len;
}

static ssize_t kfetch_write(struct file *filp, const char __user *buffer,
			    size_t length, loff_t *offset)
{
	int mask_info;

	if (length != sizeof(mask_info))        /* prevents stack overflow */
		return -EINVAL;
	if (copy_from_user(&mask_info, buffer, sizeof(mask_info))) {
		pr_alert("kfetch: failed to copy data from user\n");
		return -EFAULT;
	}
	if (mask_info & ~KFETCH_FULL_INFO)
		return -EINVAL;

	mutex_lock(&kfetch_lock);
	kfetch_mask = mask_info;
	mutex_unlock(&kfetch_lock);
	return length;
}

static const struct file_operations kfetch_ops = {
	.owner   = THIS_MODULE,
	.read    = kfetch_read,
	.write   = kfetch_write,
	.open    = kfetch_open,
	.release = kfetch_release,
};

//init and exit the module node
static char *kfetch_devnode(const struct device *dev, umode_t *mode)
{
	if (mode)
		*mode = 0666;   /* readable/writable by non-root too */
	return NULL;
}

static int __init kfetch_init(void)
{
	struct device *dev;
	int ret;

	ret = alloc_chrdev_region(&kfetch_devt, 0, 1, KFETCH_DEV_NAME);
	if (ret)
		return ret;

	cdev_init(&kfetch_cdev, &kfetch_ops);
	ret = cdev_add(&kfetch_cdev, kfetch_devt, 1);
	if (ret)
		goto err_region;

	kfetch_class = class_create(KFETCH_DEV_NAME);
	if (IS_ERR(kfetch_class)) {
		ret = PTR_ERR(kfetch_class);
		goto err_cdev;
	}
	kfetch_class->devnode = kfetch_devnode;

	dev = device_create(kfetch_class, NULL, kfetch_devt, NULL,
			    KFETCH_DEV_NAME);
	if (IS_ERR(dev)) {
		ret = PTR_ERR(dev);
		goto err_class;
	}

	pr_info("kfetch: loaded, /dev/%s major=%d\n", KFETCH_DEV_NAME,
		MAJOR(kfetch_devt));
	return 0;

err_class:
	class_destroy(kfetch_class);
err_cdev:
	cdev_del(&kfetch_cdev);
err_region:
	unregister_chrdev_region(kfetch_devt, 1);
	return ret;
}

static void __exit kfetch_exit(void)
{
	device_destroy(kfetch_class, kfetch_devt);
	class_destroy(kfetch_class);
	cdev_del(&kfetch_cdev);
	unregister_chrdev_region(kfetch_devt, 1);
	pr_info("kfetch: unloaded\n");
}

module_init(kfetch_init);
module_exit(kfetch_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("315512068");
MODULE_DESCRIPTION("kfetch: system information fetching kernel module");
